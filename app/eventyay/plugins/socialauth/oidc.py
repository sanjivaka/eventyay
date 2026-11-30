"""Ownership and request-lifetime checks for Eventyay's single managed OIDC app."""
import json
from urllib.parse import urlparse
from uuid import uuid4

import requests
from allauth.account.internal.decorators import login_not_required
from allauth.socialaccount.adapter import get_adapter
from allauth.socialaccount.models import SocialAccount, SocialApp
from allauth.socialaccount.providers.oauth2.client import OAuth2Error
from allauth.socialaccount.providers.oauth2.views import OAuth2CallbackView, OAuth2LoginView
from allauth.socialaccount.providers.openid_connect.provider import OpenIDConnectProvider
from allauth.socialaccount.providers.openid_connect.views import OpenIDConnectOAuth2Adapter
from allauth.socialaccount.views import signup
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.core.validators import URLValidator
from django.db import transaction
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.utils.functional import cached_property
from django.utils.translation import gettext_lazy as _
from pydantic import ValidationError as SchemaValidationError

from eventyay.base.settings import GlobalSettingsObject_SettingsStore

from .schemas.login_providers import OIDCProviderConfig, is_oidc_provider_id


def validate_issuer(value: str) -> str:
    issuer = value.strip()
    try:
        URLValidator(schemes=['https'])(issuer)
        parsed = urlparse(issuer)
        _ = parsed.port  # Reject invalid port numbers.
        if parsed.username is not None or '?' in issuer or '#' in issuer:
            raise ValueError
    except (ValueError, ValidationError):
        raise ValidationError(_('Enter a valid HTTPS issuer URL.')) from None
    return issuer


def matching_apps(provider_id: str) -> list[SocialApp]:
    # Allauth also matches the generic provider type; only the effective ID is relevant.
    return [
        app for app in get_adapter().list_apps(None, provider=provider_id)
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
        not app.pk or app.provider != 'openid_connect' or app.provider_id != provider_id
        or not isinstance(app.settings, dict)
        or not config.get('issuer') or app.settings.get('server_url') != config['issuer']
        or app.client_id != config.get('client_id') or app.secret != config.get('secret')
    ):
        raise ValidationError(_('The existing OpenID Connect application does not match the saved settings.'))
    return app


def save_oidc_app(config: dict, submitted_issuer: str | None, client_id: str, secret: str) -> None:
    if (
        len(client_id) > SocialApp._meta.get_field('client_id').max_length
        or len(secret) > SocialApp._meta.get_field('secret').max_length
    ):
        raise ValidationError(_('The OpenID Connect client ID or secret is too long.'))
    original = config.get('issuer', '')
    issuer = validate_issuer(original if submitted_issuer is None else submitted_issuer)
    provider_id = config.get('provider_id', 'openid_connect')
    app = owned_app(config)
    links = SocialAccount.objects.filter(provider=provider_id)
    if not original and links.exists():
        raise ValidationError(_('The issuer for the existing OIDC links is unknown.'))
    if original and original != issuer:
        if app is None and links.exists():
            raise ValidationError(_('Cannot establish ownership of the previous OIDC links.'))
        new_id = f'oidc-{uuid4().hex}'
        if matching_apps(new_id) or SocialAccount.objects.filter(provider=new_id).exists():
            raise ValidationError(_('The new OpenID Connect provider ID is already in use.'))
        links.delete()
        provider_id = new_id
    if app is None:
        app = SocialApp(provider='openid_connect', name='OpenID Connect')
    if original != issuer:
        app.settings = {}
    app.provider_id = provider_id
    app.client_id = client_id
    app.secret = secret
    app.settings = {**app.settings, 'server_url': issuer}
    app.save()
    config.update(issuer=issuer, provider_id=provider_id, client_id=client_id, secret=secret)


def delete_oidc_app(config: dict) -> None:
    app = owned_app(config)
    if app is not None:
        app.delete()


def get_managed_oidc_provider(
    request: HttpRequest, provider_id: str, client_id: str | None = None
) -> 'EventyayOIDCProvider':
    if not is_oidc_provider_id(provider_id):
        raise SocialApp.DoesNotExist
    try:
        row = GlobalSettingsObject_SettingsStore.objects.get(key='login_providers')
        raw = json.loads(row.value)
        config = OIDCProviderConfig.model_validate(raw.get('openid_connect') if isinstance(raw, dict) else None)
        if (
            not config.state or not config.issuer or not config.client_id or not config.secret
            or config.provider_id != provider_id or (client_id is not None and config.client_id != client_id)
        ):
            raise SocialApp.DoesNotExist
        if validate_issuer(config.issuer) != config.issuer:
            raise SocialApp.DoesNotExist
        app = owned_app(config.model_dump())
    except (ValueError, SchemaValidationError, ValidationError, GlobalSettingsObject_SettingsStore.DoesNotExist) as exc:
        raise SocialApp.DoesNotExist from exc
    if app is None:
        raise SocialApp.DoesNotExist
    return EventyayOIDCProvider(request, app=app)


def lock_configuration() -> None:
    try:
        GlobalSettingsObject_SettingsStore.objects.select_for_update().get(key='login_providers')
    except GlobalSettingsObject_SettingsStore.DoesNotExist as exc:
        raise SocialApp.DoesNotExist from exc


class OIDCRequestsSession(requests.Session):
    def send(self, request, **kwargs):
        # Keep discovery, token and userinfo requests (including redirects) on TLS.
        if urlparse(request.url).scheme != 'https':
            raise requests.exceptions.InvalidURL('OIDC endpoints must use HTTPS.')
        return super().send(request, **kwargs)


class EventyayOIDCAdapter(OpenIDConnectOAuth2Adapter):
    @cached_property
    def provider(self):
        return get_managed_oidc_provider(self.request, self.provider_id)

    def get_provider(self):
        return self.provider

    @property
    def openid_config(self):
        config = super().openid_config
        if config.get('issuer') != self.provider.app.settings['server_url']:
            raise OAuth2Error('OIDC discovery issuer does not match the configured issuer.')
        for key in ('authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri'):
            if key not in config:
                continue
            url = config[key]
            if not isinstance(url, str):
                raise OAuth2Error('OIDC endpoints must use HTTPS.')
            parsed = urlparse(url)
            if parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None:
                raise OAuth2Error('OIDC endpoints must use HTTPS.')
        return config

    def complete_login(self, request, app, token, **kwargs):
        login = super().complete_login(request, app, token, **kwargs)
        data = login.account.extra_data
        if 'id_token' in data and 'userinfo' in data:
            if data['id_token'].get('sub') != data['userinfo'].get('sub'):
                raise OAuth2Error('OIDC userinfo subject does not match the ID token.')
        # External requests are finished. Hold the same lock as the admin save
        # through Allauth's lookup, account writes and login completion.
        lock_configuration()
        current = get_managed_oidc_provider(request, self.provider_id).app
        if (
            current.pk != app.pk or current.client_id != app.client_id or current.secret != app.secret
            or current.settings != app.settings
        ):
            raise SocialApp.DoesNotExist
        return login


class EventyayOIDCProvider(OpenIDConnectProvider):
    package = 'allauth.socialaccount.providers.openid_connect'
    oauth2_adapter_class = EventyayOIDCAdapter

    @property
    def server_url(self):
        # Preserve the issuer identifier; remove a slash only when constructing discovery.
        return self.app.settings['server_url'].rstrip('/') + '/.well-known/openid-configuration'


def oidc_error(request: HttpRequest) -> HttpResponse:
    messages.error(request, _('OpenID Connect login could not be completed. Please try again.'))
    return redirect('auth.login')


@login_not_required
def oidc_login(request: HttpRequest, provider_id: str) -> HttpResponse:
    try:
        return OAuth2LoginView.adapter_view(EventyayOIDCAdapter(request, provider_id))(request)
    except SocialApp.DoesNotExist as exc:
        raise Http404 from exc
    except (OAuth2Error, requests.RequestException, KeyError, ValueError):
        return oidc_error(request)


@login_not_required
@transaction.atomic
def oidc_callback(request: HttpRequest, provider_id: str) -> HttpResponse:
    try:
        return OAuth2CallbackView.adapter_view(EventyayOIDCAdapter(request, provider_id))(request)
    except SocialApp.DoesNotExist as exc:
        raise Http404 from exc
    except (OAuth2Error, requests.RequestException, KeyError, ValueError):
        # Avoid committing partial writes if an exception occurs in login completion.
        transaction.set_rollback(True)
        return oidc_error(request)


@login_not_required
def social_signup(request: HttpRequest) -> HttpResponse:
    pending = request.session.get('socialaccount_sociallogin', {})
    provider = pending.get('provider', {}) if isinstance(pending, dict) else {}
    if isinstance(provider, dict) and provider.get('id') == 'openid_connect':
        with transaction.atomic():
            try:
                lock_configuration()
            except SocialApp.DoesNotExist:
                request.session.pop('socialaccount_sociallogin', None)
                return oidc_error(request)
            return signup(request)
    return signup(request)
