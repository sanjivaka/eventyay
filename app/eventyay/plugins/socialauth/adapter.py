import functools
import logging
from typing import cast

import requests
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount import app_settings
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from django.conf import settings
from django.contrib import messages
from django.http import HttpRequest, HttpResponseRedirect
from django.urls import reverse
from django.utils.translation import gettext_lazy as _

from eventyay.base.auth import SPAM_ACCOUNT_ERROR
from eventyay.base.models import User
from eventyay.base.operational_logging import OUTCOME_FAILURE, is_safe_identifier, log_event
from eventyay.base.settings import GlobalSettingsObject

from .oidc import OIDC, active_social_providers, oidc_response_hook


logger = logging.getLogger(__name__)


def require_provider_enabled(request, provider):
    # For OIDC, provider is the registration-specific SocialAccount.provider, so a retired registration fails.
    gs = GlobalSettingsObject()
    login_providers = gs.settings.get('login_providers', as_type=dict) or {}
    if provider not in active_social_providers(login_providers):
        logger.warning('Social login attempt for unavailable provider: %s', provider)
        messages.error(request, _('This login method is not available.'))
        raise ImmediateHttpResponse(
            HttpResponseRedirect(reverse('auth.login'))
        )


def graceful_oidc_request(request, send):
    # Allauth fetches OIDC discovery outside its callback error handler and in views without one;
    # it turns ImmediateHttpResponse into a response in those views and in AccountMiddleware.
    def oidc_request(*args, **kwargs):
        try:
            return send(*args, **kwargs)
        except requests.RequestException as e:
            logger.warning('OpenID Connect request failed: %s', e)
            log_event('core', 'auth.login', OUTCOME_FAILURE, error_code='social_error', backend=OIDC)
            messages.error(request, _('This login method is not available.'))
            raise ImmediateHttpResponse(HttpResponseRedirect(reverse('auth.login'))) from e

    return oidc_request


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
    # https://foundation.wikimedia.org/wiki/Policy:Wikimedia_Foundation_User-Agent_Policy
    def get_requests_session(self):
        dj_request = cast(HttpRequest, self.request)
        site_url = dj_request.build_absolute_uri('/')
        try:
            contact = settings.ADMINS[0][1]
        except (AttributeError, IndexError):
            contact = 'webmaster@eventyay.com'
        user_agent = f'eventyay/1.0 ({site_url}; {contact})'

        session = requests.Session()
        session.headers.update({'User-Agent': user_agent})
        session.request = functools.partial(session.request, timeout=app_settings.REQUESTS_TIMEOUT)
        match = dj_request.resolver_match
        if match and (match.url_name or '').startswith('openid_connect_'):
            # Allauth makes every OIDC back-channel request inside its openid_connect_* views.
            app = self.get_app(dj_request, provider=match.kwargs['provider_id'])
            session.hooks['response'].append(oidc_response_hook(app.settings.get('issuer')))
            session.request = graceful_oidc_request(dj_request, session.request)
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

    def populate_user(self, request, sociallogin, data):
        # Runs while Allauth builds the login, before it looks up, updates or links any stored account.
        if sociallogin.provider.id == OIDC:
            extra_data = sociallogin.account.extra_data or {}
            id_token, userinfo = extra_data.get('id_token') or {}, extra_data.get('userinfo')
            if (
                not id_token.get('sub')
                or id_token.get('iss') != sociallogin.provider.app.settings.get('issuer')
                or (userinfo is not None and userinfo.get('sub') != id_token['sub'])
            ):
                logger.warning('Rejected an OpenID Connect identity not matching the configured issuer')
                messages.error(request, _('This login method is not available.'))
                raise ImmediateHttpResponse(HttpResponseRedirect(reverse('auth.login')))
            require_provider_enabled(request, sociallogin.account.provider)
        return super().populate_user(request, sociallogin, data)

    def save_user(self, request, sociallogin, form=None):
        if sociallogin.provider.id == OIDC:
            # A pending signup restored from the session may come from a registration retired meanwhile.
            require_provider_enabled(request, sociallogin.account.provider)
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
