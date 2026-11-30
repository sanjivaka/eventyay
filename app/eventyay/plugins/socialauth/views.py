import json
import logging
from enum import StrEnum
from urllib.parse import parse_qs, urljoin, urlparse
from uuid import uuid4

from allauth.socialaccount.adapter import get_adapter
from allauth.socialaccount.models import SocialApp
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import MultipleObjectsReturned
from django.core.exceptions import ValidationError as FormValidationError
from django.db import transaction
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.crypto import constant_time_compare, salted_hmac
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext_lazy as _
from django.views.generic import TemplateView, View
from pydantic import ValidationError

from eventyay.base.operational_logging import OUTCOME_FAILURE, log_event
from eventyay.base.settings import GlobalSettingsObject, GlobalSettingsObject_SettingsStore
from eventyay.common.consts import KEY_SOCIAL_KEEP_LOGGED_IN
from eventyay.control.permissions import AdministratorPermissionRequiredMixin

from .oidc import delete_oidc_app, save_oidc_app
from .schemas.login_providers import LoginProviders, is_oidc_provider_id, read_login_providers
from .schemas.oauth2_params import OAuth2Params


logger = logging.getLogger(__name__)


def normalize_login_providers(raw: object) -> dict:
    values = raw if raw is not None else {}
    if not isinstance(values, dict):
        raise ValueError('Social login settings must be an object.')
    known = {key: value if isinstance(value := values.get(key), dict) else {} for key in LoginProviders.model_fields}
    validated = LoginProviders.model_validate(known).model_dump()
    return {**values, **{key: {**known[key], **config} for key, config in validated.items()}}


def configuration_revision(providers: dict) -> str:
    # Do not expose credentials in the revision marker.
    value = json.dumps(providers, sort_keys=True, separators=(',', ':'))
    return salted_hmac('eventyay.socialauth.configuration', value, algorithm='sha256').hexdigest()


class OAuthLoginView(View):
    def get(self, request: HttpRequest, provider: str) -> HttpResponse:
        self.set_oauth2_params(request)

        next_url = request.GET.get('next', '')
        if next_url and url_has_allowed_host_and_scheme(next_url, allowed_hosts=None):
            request.session['socialauth_next_url'] = next_url

        gs = GlobalSettingsObject()
        login_providers = read_login_providers(gs)
        known_providers = frozenset(LoginProviders.model_fields.keys())
        if (
            provider not in known_providers
            or not isinstance(login_providers.get(provider), dict)
            or not login_providers[provider].get('state')
            or not login_providers[provider].get('client_id')
            or not login_providers[provider].get('secret')
        ):
            messages.error(request, _('This login method is not available.'))
            log_event('core', 'auth.login', OUTCOME_FAILURE, error_code='social_provider_unavailable')
            return redirect('auth.login')
        provider_config = login_providers[provider]
        if provider_config.get('is_preferred'):
            request.session[KEY_SOCIAL_KEEP_LOGGED_IN] = True
        else:
            request.session.pop(KEY_SOCIAL_KEEP_LOGGED_IN, None)
        client_id = provider_config.get('client_id')
        adapter = get_adapter()
        provider_id = provider_config.get('provider_id', provider) if provider == 'openid_connect' else provider
        if provider == 'openid_connect' and not is_oidc_provider_id(provider_id):
            messages.error(request, _('This login method is not available.'))
            return redirect('auth.login')
        try:
            provider_instance = adapter.get_provider(request, provider_id, client_id=client_id)
            login_url = provider_instance.get_login_url(request)
        except (SocialApp.DoesNotExist, MultipleObjectsReturned):
            messages.error(request, _('This login method is not available.'))
            return redirect('auth.login')
        return redirect(login_url)

    @staticmethod
    def set_oauth2_params(request: HttpRequest) -> None:
        """Store OAuth2 params in session for Talk module SSO handoff."""
        next_url = request.GET.get('next', '')
        if not next_url:
            return

        parsed = urlparse(next_url)

        # Only allow relative URLs
        if parsed.netloc or parsed.scheme:
            return

        params = parse_qs(parsed.query)
        sanitized_params = {k: v[0] for k, v in params.items() if k in OAuth2Params.model_fields.keys()}

        try:
            oauth2_params = OAuth2Params.model_validate(sanitized_params)
            request.session['oauth2_params'] = oauth2_params.model_dump()
        except ValidationError as e:
            logger.warning('Ignore invalid OAuth2 parameters: %s.', e)


class SocialLoginView(AdministratorPermissionRequiredMixin, TemplateView):
    template_name = 'socialauth/social_auth_settings.html'

    class SettingState(StrEnum):
        ENABLED = 'enabled'
        DISABLED = 'disabled'
        CREDENTIALS = 'credentials'

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        raw = (
            GlobalSettingsObject_SettingsStore.objects.filter(key='login_providers')
            .values_list('value', flat=True)
            .first()
        )
        try:
            login_providers = normalize_login_providers(json.loads(raw) if raw is not None else None)
        except ValueError:
            context['invalid_login_providers'] = True
            return context
        context['login_providers'] = {key: login_providers[key] for key in LoginProviders.model_fields}
        context['configuration_revision'] = configuration_revision(login_providers)
        context['oidc_callback'] = self.request.build_absolute_uri(
            reverse('openid_connect_callback', args=[login_providers['openid_connect']['provider_id']])
        )
        context['any_preferred'] = any(
            p.get('state', False) and p.get('is_preferred', False) for p in context['login_providers'].values()
        )
        context['tickets_domain'] = urljoin(settings.SITE_URL, settings.BASE_PATH).rstrip('/')
        return context

    def post(self, request, *args, **kwargs):
        try:
            self.save_login_providers(request)
        except FormValidationError as exc:
            messages.error(request, exc.messages[0])
        return redirect(self.get_success_url())

    @transaction.atomic
    def save_login_providers(self, request):
        row, _created = GlobalSettingsObject_SettingsStore.objects.select_for_update().get_or_create(
            key='login_providers',
            defaults={'value': '{}'},
        )
        try:
            raw = json.loads(row.value)
            login_providers = normalize_login_providers(raw)
        except ValueError as exc:
            raise FormValidationError(_('Repair the invalid stored social login settings before saving.')) from exc
        previous_revision = configuration_revision(login_providers)
        if not constant_time_compare(request.POST.get('configuration_revision', ''), previous_revision):
            raise FormValidationError(_('Social login settings changed. Reload the form and try again.'))
        setting_state = request.POST.get('save_credentials', '').lower()

        self._apply_preferred_provider(request, login_providers)

        for provider in LoginProviders.model_fields.keys():
            if setting_state == self.SettingState.CREDENTIALS:
                self.update_credentials(request, provider, login_providers)
            else:
                self.update_provider_state(request, provider, login_providers)

        if configuration_revision(login_providers) != previous_revision:
            for provider, default in normalize_login_providers(None).items():
                if (
                    raw
                    and provider in raw
                    and not isinstance(raw[provider], dict)
                    and login_providers[provider] == default
                ):
                    login_providers[provider] = raw[provider]
            login_providers['_revision'] = uuid4().hex
            GlobalSettingsObject().settings.set('login_providers', login_providers)

    def _apply_preferred_provider(self, request, login_providers):
        preferred = request.POST.get('preferred_provider', '').strip().lower()
        valid_providers = set(LoginProviders.model_fields.keys())

        if not preferred:
            return
        if preferred != 'none' and preferred not in valid_providers:
            logger.warning('Ignoring invalid preferred provider value: %s', preferred)
            return
        if preferred != 'none' and not login_providers[preferred]['state']:
            return
        for provider in valid_providers:
            login_providers[provider]['is_preferred'] = provider == preferred

    def update_credentials(self, request, provider, login_providers):
        if provider == 'openid_connect':
            update_oidc_credentials(request, login_providers[provider])
            return
        client_id_value = request.POST.get(f'{provider}_client_id', '')
        secret_value = request.POST.get(f'{provider}_secret', '')

        if client_id_value and secret_value:
            login_providers[provider]['client_id'] = client_id_value
            login_providers[provider]['secret'] = secret_value

            SocialApp.objects.update_or_create(
                provider=provider,
                defaults={
                    'client_id': client_id_value,
                    'secret': secret_value,
                },
            )

    def update_provider_state(self, request, provider, login_providers):
        action = request.POST.get(f'{provider}_login', '').lower()
        if action not in (self.SettingState.ENABLED, self.SettingState.DISABLED):
            return
        config = login_providers[provider]
        config['state'] = action == self.SettingState.ENABLED
        if not config['state']:
            config['is_preferred'] = False
            if provider == 'openid_connect':
                delete_oidc_app(config)
            else:
                SocialApp.objects.filter(provider=provider).delete()
        elif config['client_id'] and config['secret']:
            if provider == 'openid_connect':
                save_oidc_app(config, None, config['client_id'], config['secret'])
            else:
                SocialApp.objects.update_or_create(
                    provider=provider, defaults={'client_id': config['client_id'], 'secret': config['secret']}
                )

    def get_success_url(self) -> str:
        return reverse('plugins:socialauth:admin.global.social.auth.settings')


def update_oidc_credentials(request: HttpRequest, config: dict) -> None:
    if not config['state'] or not any(key.startswith('openid_connect_') for key in request.POST):
        return
    issuer = request.POST.get('openid_connect_issuer', config['issuer']).strip()
    client_id = request.POST.get('openid_connect_client_id', config['client_id'])
    secret = request.POST.get('openid_connect_secret', '')
    if not (issuer or client_id or secret):
        return
    if not secret and issuer == config['issuer'] and client_id == config['client_id']:
        secret = config['secret']
    if not client_id or not secret:
        raise FormValidationError(_('Enter both the OpenID Connect client ID and secret.'))
    save_oidc_app(config, issuer, client_id, secret)
    if 'openid_connect_display_name' in request.POST:
        config['display_name'] = request.POST['openid_connect_display_name'].strip()
