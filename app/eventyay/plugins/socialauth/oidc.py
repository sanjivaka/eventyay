"""One administrator-managed OpenID Connect registration; trust model: doc/platform-administration/configuration.rst."""

import hashlib
from collections.abc import Callable
from urllib.parse import urlsplit

import requests


OIDC = 'openid_connect'
OIDC_LABEL = 'OpenID Connect'
DISCOVERY_PATH = '/.well-known/openid-configuration'
# Only SocialApps with a provider_id Eventyay generates are managed; other openid_connect apps are never touched.
MANAGED_APP_ID = r'^oidc-[0-9a-f]{32}$'


def oidc_provider_id(issuer: str, client_id: str) -> str:
    # iss + sub is the stable OIDC identity (Core 1.0, section 5.7); links are namespaced by the exact
    # registration. is_valid_issuer() rejects whitespace, so the newline keeps the pair unambiguous.
    return 'oidc-' + hashlib.sha256(f'{issuer}\n{client_id}'.encode()).hexdigest()[:32]


def is_https_url(url: object) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url)
        return parts.scheme == 'https' and bool(parts.hostname) and parts.port != 0 and parts.username is None
    except ValueError:  # e.g. an invalid IPv6 literal or port
        return False


def is_valid_issuer(issuer: str) -> bool:
    return is_https_url(issuer) and not any(c in '?#' or c.isspace() for c in issuer)


def oidc_app_fields(config: dict) -> dict:
    issuer = config['issuer']
    return {
        'provider_id': oidc_provider_id(issuer, config['client_id']),
        'name': config.get('label') or OIDC_LABEL,
        'client_id': config['client_id'],
        'secret': config['secret'],
        # Discovery 1.0, section 4.1 builds the discovery URL; the stored issuer itself stays exact.
        'settings': {
            'issuer': issuer,
            'server_url': issuer.removesuffix('/') + DISCOVERY_PATH,
            'oauth_pkce_enabled': True,
        },
    }


def active_social_providers(login_providers: dict) -> set[str]:
    """SocialAccount.provider values allowed to authenticate now; retired OIDC registrations are excluded."""
    return {
        oidc_provider_id(config.get('issuer', ''), config['client_id']) if key == OIDC else key
        for key, config in login_providers.items()
        if isinstance(config, dict)
        and config.get('state')
        and config.get('client_id')
        and config.get('secret')
        and (key != OIDC or config.get('issuer'))
    }


def social_provider_label(provider: str, labels: dict) -> str:
    return OIDC_LABEL if provider.startswith('oidc-') else labels.get(provider, provider)


def oidc_response_hook(issuer: str) -> Callable[..., requests.Response]:
    # requests runs response hooks before it follows redirects, so a redirect target never receives the
    # client secret, code or tokens, and no endpoint from non-matching metadata is ever contacted.
    def check(response: requests.Response, **kwargs) -> requests.Response:
        if response.is_redirect:
            raise requests.exceptions.TooManyRedirects('OpenID Connect endpoints must not redirect.')
        if response.ok and urlsplit(response.request.url).path.endswith(DISCOVERY_PATH):
            config = response.json()
            if not isinstance(config, dict) or config.get('issuer') != issuer:
                raise requests.exceptions.InvalidURL('OpenID Connect metadata does not match the configured issuer.')
            # Token-endpoint ID tokens are trusted without a signature check (Core 1.0, section 3.1.3.7),
            # so TLS is what protects them; browser-facing endpoints must not downgrade either.
            urls = [config.get('authorization_endpoint'), config.get('token_endpoint')]
            optional = ('userinfo_endpoint', 'jwks_uri', 'end_session_endpoint')
            urls += [config[key] for key in optional if config.get(key)]
            if not all(map(is_https_url, urls)):
                raise requests.exceptions.InvalidURL('OpenID Connect endpoints require HTTPS.')
        return response

    return check
