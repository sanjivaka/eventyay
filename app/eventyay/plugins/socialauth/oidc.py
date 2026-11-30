"""Ownership and request-lifetime checks for Eventyay's single managed OIDC app."""

import json
from contextlib import ExitStack
from hashlib import blake2b
from urllib.parse import urlparse
from uuid import uuid4

import requests
from allauth.account.internal.flows.reauthentication import STATE_SESSION_KEY
from allauth.socialaccount.adapter import get_adapter
from allauth.socialaccount.internal import statekit
from allauth.socialaccount.models import SocialAccount, SocialApp, SocialToken
from allauth.socialaccount.providers.oauth2.client import OAuth2Error
from allauth.socialaccount.providers.oauth2.views import OAuth2CallbackView, OAuth2LoginView
from allauth.socialaccount.providers.openid_connect.provider import OpenIDConnectProvider
from allauth.socialaccount.providers.openid_connect.views import OpenIDConnectOAuth2Adapter
from allauth.socialaccount.views import signup
from django.contrib import messages
from django.contrib.auth.decorators import login_not_required
from django.core.exceptions import ValidationError
from django.core.validators import URLValidator
from django.db import connection, transaction
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.utils.functional import cached_property
from django.utils.translation import gettext_lazy as _

from eventyay.base.operational_logging import OUTCOME_FAILURE, log_event
from eventyay.base.settings import GlobalSettingsObject_SettingsStore

from .schemas.login_providers import OIDCProviderConfig, is_oidc_provider_id


OIDC_REVISION = 'eventyay_oidc_revision'
PENDING_SIGNUP = 'socialaccount_sociallogin'
MAX_SUBJECT_LENGTH = SocialAccount._meta.get_field('uid').max_length


def validate_issuer(value: str) -> str:
    issuer = value.strip()
    try:
        URLValidator(schemes=['https'])(issuer)
        parsed = urlparse(issuer)
        if parsed.port == 0 or parsed.username is not None or '?' in issuer or '#' in issuer:
            raise ValueError
    except (ValueError, ValidationError):
        raise ValidationError(_('Enter a valid HTTPS issuer URL.')) from None
    return issuer


def matching_apps(provider_id: str) -> list[SocialApp]:
    # Allauth also matches the generic provider type; only the effective ID is relevant.
    return [
        app
        for app in get_adapter().list_apps(None, provider=provider_id)
        if (app.provider_id or app.provider) == provider_id
    ]


def owned_app(config: dict) -> SocialApp | None:
    provider_id = config.get('provider_id', 'openid_connect')
    if not is_oidc_provider_id(provider_id):
        raise ValidationError(_('The saved OpenID Connect provider ID is invalid.'))
    apps = matching_apps(provider_id)
    if not apps:
        return None
    if len(apps) != 1:
        raise ValidationError(_('The saved OpenID Connect provider ID is ambiguous.'))
    app = apps[0]
    if (
        not app.pk
        or app.provider != 'openid_connect'
        or app.provider_id != provider_id
        or (config.get('app_id') is not None and config['app_id'] != app.pk)
        or not isinstance(app.settings, dict)
        or not config.get('issuer')
        or app.settings.get('server_url') != config['issuer']
        or app.client_id != config.get('client_id')
        or app.secret != config.get('secret')
    ):
        raise ValidationError(_('The existing OpenID Connect application does not match the saved settings.'))
    return app


def save_oidc_app(config: dict, submitted_issuer: str | None, client_id: str, secret: str) -> None:
    if (
        len(client_id) > SocialApp._meta.get_field('client_id').max_length
        or len(secret) > SocialApp._meta.get_field('secret').max_length
    ):
        raise ValidationError(_('The OpenID Connect client ID or secret is too long.'))
    original = config['issuer']
    issuer = validate_issuer(original if submitted_issuer is None else submitted_issuer)
    provider_id = config['provider_id']
    app = owned_app(config)
    if not original and SocialAccount.objects.filter(provider=provider_id).exists():
        raise ValidationError(_('The issuer for the existing OIDC links is unknown.'))
    changed_identity = original and (original != issuer or config['client_id'] != client_id)
    if changed_identity:
        new_id = f'oidc-{uuid4().hex}'
        if matching_apps(new_id) or SocialAccount.objects.filter(provider=new_id).exists():
            raise ValidationError(_('The new OpenID Connect provider ID is already in use.'))
        if app:
            SocialToken.objects.filter(app=app, account__provider=provider_id).delete()
        provider_id = new_id
    if app is None:
        app = SocialApp(provider='openid_connect', name='OpenID Connect')
    if original != issuer:
        app.settings = {}
    if not app.pk or original != issuer or app.client_id != client_id or app.secret != secret:
        app.settings[OIDC_REVISION] = uuid4().hex
    app.provider_id = provider_id
    app.client_id = client_id
    app.secret = secret
    app.settings = {**app.settings, 'server_url': issuer}
    app.save()
    config.update(issuer=issuer, provider_id=provider_id, client_id=client_id, secret=secret, app_id=app.pk)


def delete_oidc_app(config: dict) -> None:
    app = owned_app(config)
    if app is not None:
        SocialToken.objects.filter(app=app, account__provider=app.provider_id).delete()
        app.delete()


def get_managed_oidc_provider(
    request: HttpRequest, provider_id: str, client_id: str | None = None, *, share_lock: bool = False
) -> 'EventyayOIDCProvider':
    if not is_oidc_provider_id(provider_id):
        raise SocialApp.DoesNotExist
    try:
        store = GlobalSettingsObject_SettingsStore
        if share_lock:
            # PostgreSQL allows other logins to share this lock, while admin
            # saves and their SocialApp changes wait for both to finish.
            table = connection.ops.quote_name(store._meta.db_table)
            with connection.cursor() as cursor:
                cursor.execute(f'SELECT value FROM {table} WHERE key = %s FOR SHARE', ['login_providers'])
                row = cursor.fetchone()
        else:
            row = store.objects.values_list('value').filter(key='login_providers').first()
        raw = json.loads(row[0]) if row else None
        config = OIDCProviderConfig.model_validate(raw.get('openid_connect') if isinstance(raw, dict) else None)
        if (
            not config.state
            or not config.issuer
            or not config.client_id
            or not config.secret
            or config.provider_id != provider_id
            or (client_id is not None and config.client_id != client_id)
        ):
            raise SocialApp.DoesNotExist
        if validate_issuer(config.issuer) != config.issuer:
            raise SocialApp.DoesNotExist
        app = owned_app(config.model_dump())
    except (ValueError, ValidationError) as exc:
        raise SocialApp.DoesNotExist from exc
    if app is None:
        raise SocialApp.DoesNotExist
    return EventyayOIDCProvider(request, app=app)


def lock_identity(provider_id: str, uid: str, email: str = '') -> None:
    # Before lookup and signup, there may be no SocialAccount row to lock.
    with connection.cursor() as cursor:
        lock_keys = [f'eventyay.socialauth:{provider_id}:{uid}']
        if email:
            lock_keys.append(f'eventyay.socialauth.email:{email.strip().casefold()}')
        for key in lock_keys:
            lock_id = int.from_bytes(blake2b(key.encode(), digest_size=8).digest(), signed=True)
            cursor.execute('SELECT pg_advisory_xact_lock(%s)', [lock_id])


class OIDCRequestsSession(requests.Session):
    def send(self, request, **kwargs):
        # Keep discovery, token and userinfo requests (including redirects) on TLS.
        if urlparse(request.url).scheme != 'https':
            raise requests.exceptions.InvalidURL('OIDC endpoints must use HTTPS.')
        return super().send(request, **kwargs)

    def rebuild_auth(self, prepared_request, response):
        # Requests strips Authorization across origins, but a 307/308 can
        # retain POST credentials in the request body.
        if prepared_request.body and self.should_strip_auth(response.request.url, prepared_request.url):
            raise requests.exceptions.InvalidURL('An OIDC redirect cannot forward credentials to another origin.')
        super().rebuild_auth(prepared_request, response)


class EventyayOIDCAdapter(OpenIDConnectOAuth2Adapter):
    @cached_property
    def provider(self):
        return get_managed_oidc_provider(self.request, self.provider_id)

    def get_provider(self):
        return self.provider

    @cached_property
    def openid_config(self):
        with get_adapter().get_requests_session() as session:
            response = session.get(self.provider.server_url)
            response.raise_for_status()
            config = response.json()
        overrides = self.provider.app.settings.get('openid_configuration_overrides', {})
        if not isinstance(config, dict) or not isinstance(overrides, dict):
            raise OAuth2Error('OIDC discovery must return an object.')
        issuer = self.provider.app.settings['server_url']
        if config.get('issuer') != issuer or overrides.get('issuer', issuer) != issuer:
            raise OAuth2Error('OIDC discovery issuer does not match the configured issuer.')
        config.update(overrides)
        methods = config.get('token_endpoint_auth_methods_supported', [])
        if not isinstance(methods, list) or any(not isinstance(method, str) for method in methods):
            raise OAuth2Error('OIDC discovery token authentication methods are invalid.')
        for key in ('authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri'):
            if key not in config:
                continue
            url = config[key]
            if not isinstance(url, str):
                raise OAuth2Error('OIDC endpoints must use HTTPS.')
            try:
                parsed = urlparse(url)
                if (
                    parsed.scheme != 'https'
                    or not parsed.hostname
                    or parsed.port == 0
                    or parsed.username is not None
                    or '#' in url
                    or any(character.isspace() for character in url)
                ):
                    raise ValueError
            except ValueError as exc:
                raise OAuth2Error('OIDC endpoints must use valid HTTPS URLs.') from exc
        return config

    def parse_token(self, data):
        if not isinstance(data, dict) or not isinstance(data.get('access_token'), str):
            raise OAuth2Error('OIDC token response is invalid.')
        if 'id_token' in data and not isinstance(data['id_token'], str):
            raise OAuth2Error('OIDC ID token is invalid.')
        return super().parse_token(data)


class EventyayOIDCCallbackAdapter(EventyayOIDCAdapter):
    def __init__(self, request, provider_id, transactions: ExitStack):
        super().__init__(request, provider_id)
        self.transactions = transactions

    def complete_login(self, request, app, token, **kwargs):
        login = super().complete_login(request, app, token, **kwargs)
        # Allauth's lookup may write before the pre-social-login hook.
        self.transactions.enter_context(transaction.atomic())
        current = get_managed_oidc_provider(request, self.provider_id, share_lock=True)
        if current.revision != self.provider.revision or (
            current.app.settings,
            current.app.client_id,
            current.app.secret,
        ) != (app.settings, app.client_id, app.secret):
            raise SocialApp.DoesNotExist
        lock_identity(self.provider_id, login.account.uid, login.user.email)
        return login


class EventyayOIDCCallbackView(OAuth2CallbackView):
    def _get_state(self, request, provider):
        state, response = super()._get_state(request, provider)
        if response is None and state.get(OIDC_REVISION) != provider.revision:
            return None, oidc_error(request, 'oidc_state_expired')
        return state, response


class EventyayOIDCProvider(OpenIDConnectProvider):
    package = 'allauth.socialaccount.providers.openid_connect'
    oauth2_adapter_class = EventyayOIDCAdapter
    supports_token_authentication = False

    @property
    def revision(self):
        return f'{self.app.pk}:{self.app.settings.get(OIDC_REVISION, "")}'

    def stash_redirect_state(self, request, *args, **kwargs):
        kwargs[OIDC_REVISION] = self.revision
        return super().stash_redirect_state(request, *args, **kwargs)

    def serialize(self):
        return {**super().serialize(), 'id': self.sub_id}

    def get_oauth2_adapter(self, request):
        adapter = super().get_oauth2_adapter(request)
        adapter.provider = self
        return adapter

    def sociallogin_from_response(self, request, response):
        subjects = []
        for claims in response.values():
            subject = claims.get('sub') if isinstance(claims, dict) else None
            if not isinstance(subject, str) or not subject or len(subject) > MAX_SUBJECT_LENGTH or '\x00' in subject:
                raise OAuth2Error('OIDC subject is invalid.')
            subjects.append(subject)
        if len(set(subjects)) != 1:
            raise OAuth2Error('OIDC userinfo subject does not match the ID token.')
        return super().sociallogin_from_response(request, response)

    def extract_uid(self, data):
        return (data.get('userinfo') or data['id_token'])['sub']

    @property
    def server_url(self):
        # Preserve the issuer identifier; remove a slash only when constructing discovery.
        return self.app.settings['server_url'].removesuffix('/') + '/.well-known/openid-configuration'


def oidc_error(request: HttpRequest, error_code: str) -> HttpResponse:
    log_event('core', 'auth.login', OUTCOME_FAILURE, error_code=error_code)
    if error_code in ('oidc_state_expired', 'oidc_signup_expired'):
        messages.error(request, _('This OpenID Connect sign-in has expired. Please start again.'))
    else:
        messages.error(request, _('OpenID Connect login could not be completed. Please try again.'))
    return redirect('auth.login')


@login_not_required
def oidc_login(request: HttpRequest, provider_id: str) -> HttpResponse:
    try:
        return OAuth2LoginView.adapter_view(EventyayOIDCAdapter(request, provider_id))(request)
    except SocialApp.DoesNotExist as exc:
        raise Http404 from exc
    except (OAuth2Error, requests.RequestException, KeyError, ValueError):
        return oidc_error(request, 'oidc_authorization_failed')


@login_not_required
def oidc_callback(request: HttpRequest, provider_id: str) -> HttpResponse:
    try:
        with ExitStack() as transactions:
            adapter = EventyayOIDCCallbackAdapter(request, provider_id, transactions)
            adapter.get_provider()
            try:
                response = EventyayOIDCCallbackView.adapter_view(adapter)(request)
                pending = request.session.get(STATE_SESSION_KEY, {})
                if (
                    pending.get('callback') == 'allauth.socialaccount.internal.flows.connect.resume_connect'
                    and pending['state']['provider']['id'] == provider_id
                ):
                    # Keep the reauthentication redirect. The user starts a
                    # fresh OIDC flow so linking still runs under the lock.
                    request.session.pop(STATE_SESSION_KEY)
                    messages.info(request, _('After confirming your identity, start OpenID Connect again.'))
                return response
            except SocialApp.DoesNotExist:
                return oidc_error(request, 'oidc_state_expired')
    except SocialApp.DoesNotExist as exc:
        state_id = request.GET.get('state', '')
        if (
            is_oidc_provider_id(provider_id)
            and state_id
            and (
                statekit.unstash_state(request, state_id=state_id, provider_id=provider_id)
                or SocialAccount.objects.filter(provider=provider_id).exists()
            )
        ):
            return oidc_error(request, 'oidc_state_expired')
        raise Http404 from exc
    except (OAuth2Error, requests.RequestException, KeyError, ValueError):
        return oidc_error(request, 'oidc_callback_failed')


@login_not_required
def social_signup(request: HttpRequest) -> HttpResponse:
    pending = request.session.get(PENDING_SIGNUP, {})
    provider = pending.get('provider', {}) if isinstance(pending, dict) else {}
    if isinstance(provider, dict) and is_oidc_provider_id(provider.get('id')):
        with transaction.atomic():
            try:
                current = get_managed_oidc_provider(
                    request, provider['id'], provider.get('app.client_id'), share_lock=True
                )
                state = pending.get('state')
                account = pending.get('account')
                if (
                    not isinstance(state, dict)
                    or state.get(OIDC_REVISION) != current.revision
                    or not isinstance(account, dict)
                    or account.get('provider') != current.sub_id
                    or not isinstance(account.get('uid'), str)
                ):
                    raise SocialApp.DoesNotExist
                lock_identity(current.sub_id, account['uid'], request.POST.get('email', ''))
                if SocialAccount.objects.filter(provider=current.sub_id, uid=account['uid']).exists():
                    raise SocialApp.DoesNotExist
            except SocialApp.DoesNotExist:
                request.session.pop(PENDING_SIGNUP, None)
                return oidc_error(request, 'oidc_signup_expired')
            return signup(request)
    return signup(request)
