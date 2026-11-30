import functools
import logging
from typing import cast

import requests
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount import app_settings
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from allauth.socialaccount.models import SocialApp
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import MultipleObjectsReturned
from django.http import HttpRequest, HttpResponseRedirect
from django.urls import reverse
from django.utils.translation import gettext_lazy as _

from eventyay.base.auth import SPAM_ACCOUNT_ERROR
from eventyay.base.models import User
from eventyay.base.operational_logging import OUTCOME_FAILURE, is_safe_identifier, log_event
from eventyay.base.settings import GlobalSettingsObject

from .oidc import OIDCRequestsSession, get_managed_oidc_provider
from .schemas.login_providers import read_login_providers

logger = logging.getLogger(__name__)


def require_provider_enabled(request, provider):
    if provider == 'openid_connect' or provider.startswith('oidc-'):
        try:
            get_managed_oidc_provider(request, provider)
        except SocialApp.DoesNotExist:
            cfg = None
        else:
            return
    else:
        cfg = read_login_providers(GlobalSettingsObject()).get(provider)
    if (
        not isinstance(cfg, dict)
        or not cfg.get('state')
        or not cfg.get('client_id')
        or not cfg.get('secret')
    ):
        logger.warning('Social login attempt for unavailable provider: %s', provider)
        messages.error(request, _('This login method is not available.'))
        raise ImmediateHttpResponse(
            HttpResponseRedirect(reverse('auth.login'))
        )


def require_not_spam(request, user):
    """Reject SSO logins for accounts marked as spam before account linking."""
    if user is None or not user.pk or not user.is_spam:
        return
    logger.warning('Social login attempt for account marked as spam: %s', user.pk)
    messages.error(request, SPAM_ACCOUNT_ERROR)
    raise ImmediateHttpResponse(HttpResponseRedirect(reverse('auth.login')))


def sync_wikimedia_username(user, sociallogin):
    if sociallogin.account.provider != 'mediawiki':
        return
    extra_data = sociallogin.account.extra_data or {}
    wikimedia_username = extra_data.get('username', extra_data.get('realname', ''))
    if wikimedia_username and user.wikimedia_username != wikimedia_username:
        user.wikimedia_username = wikimedia_username
        user.save(update_fields=['wikimedia_username'])


def lookup_by_wikimedia_username(sociallogin) -> User | None:
    """Fallback lookup when the MediaWiki OAuth consumer does not return an email."""
    if sociallogin.account.provider != 'mediawiki':
        return None
    extra_data = sociallogin.account.extra_data or {}
    wikimedia_username = extra_data.get('username', '')
    if not wikimedia_username:
        return None
    rows = list(User.objects.filter(wikimedia_username=wikimedia_username)[:2])
    if len(rows) == 0:
        return None
    if len(rows) > 1:
        logger.warning(
            'Multiple users share wikimedia_username=%s; skipping fallback lookup',
            wikimedia_username,
        )
        return None
    return rows[0]


class CustomSocialAccountAdapter(DefaultSocialAccountAdapter):
    def get_provider(self, request, provider, client_id=None):
        if (provider == 'openid_connect' and client_id is not None
                and getattr(getattr(request, 'resolver_match', None), 'url_name', None) == 'socialaccount_signup'):
            # Allauth serializes the provider type; the pending account carries the subprovider ID.
            pending = request.session.get('socialaccount_sociallogin', {})
            account = pending.get('account', {}) if isinstance(pending, dict) else {}
            account_provider = account.get('provider') if isinstance(account, dict) else None
            try:
                return get_managed_oidc_provider(request, account_provider, client_id)
            except (SocialApp.DoesNotExist, MultipleObjectsReturned) as exc:
                raise ValueError('The OIDC signup has expired.') from exc
        if provider == 'openid_connect' or provider.startswith('oidc-'):
            return get_managed_oidc_provider(request, provider, client_id)
        instance = super().get_provider(request, provider, client_id)
        # A different OIDC app is not an Eventyay-configured authentication method.
        if instance.id == 'openid_connect':
            raise SocialApp.DoesNotExist
        return instance

    # https://foundation.wikimedia.org/wiki/Policy:Wikimedia_Foundation_User-Agent_Policy
    def get_requests_session(self):
        dj_request = cast(HttpRequest, self.request)
        site_url = dj_request.build_absolute_uri('/')
        try:
            contact = settings.ADMINS[0][1]
        except (AttributeError, IndexError):
            contact = 'webmaster@eventyay.com'
        user_agent = f'eventyay/1.0 ({site_url}; {contact})'

        url_name = getattr(getattr(dj_request, 'resolver_match', None), 'url_name', None)
        session = (
            OIDCRequestsSession()
            if url_name in ('openid_connect_login', 'openid_connect_callback') else requests.Session()
        )
        session.headers.update({'User-Agent': user_agent})
        session.request = functools.partial(session.request, timeout=app_settings.REQUESTS_TIMEOUT)
        return session

    def on_authentication_error(self, request, provider, error=None, exception=None, extra_context=None):
        log_event(
            'core',
            'auth.login',
            OUTCOME_FAILURE,
            error_code='social_error',
            backend=provider if is_safe_identifier(provider) else 'social',
        )
        logger.error('Error while authorizing with %s: %s - %s', provider, error, exception)
        raise ImmediateHttpResponse(HttpResponseRedirect(reverse('control:index')))

    def save_user(self, request, sociallogin, form=None):
        user = super().save_user(request, sociallogin, form)
        sync_wikimedia_username(user, sociallogin)
        return user

    def pre_social_login(self, request, sociallogin):
        super().pre_social_login(request, sociallogin)
        require_provider_enabled(request, sociallogin.account.provider)

        # Email lookup failed — MediaWiki consumer likely lacks email permission.
        # Fall back to matching by wikimedia_username set on the User profile.
        if not sociallogin.is_existing:
            user = lookup_by_wikimedia_username(sociallogin)
            if user is not None:
                sociallogin.user = user
                # _did_authenticate_by_email is already None here: _lookup_by_email
                # only sets it when it finds a match, which it didn't (we're in the
                # not-existing branch).  No password-wipe risk.

        if sociallogin.is_existing:
            sync_wikimedia_username(sociallogin.user, sociallogin)

        # Runs last so it also covers the wikimedia_username fallback above.
        require_not_spam(request, getattr(sociallogin, 'user', None))
