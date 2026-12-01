"""Generic OpenID Connect login through stock allauth, with the IdP mocked at the HTTP layer."""

import hashlib
import time
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
import responses
from allauth.account.models import EmailAddress
from allauth.socialaccount.models import SocialAccount, SocialApp
from django.test import Client, RequestFactory
from django.urls import reverse

from eventyay.base.models import User
from eventyay.base.models.auth import StaffSession
from eventyay.base.settings import GlobalSettingsObject
from eventyay.eventyay_common.templatetags.auth_login_tags import get_login_context
from eventyay.plugins.socialauth.oidc import active_social_providers, social_provider_label


ISSUER = 'https://id.example.com/realms/eventyay'
OTHER_ISSUER = 'https://id.example.com/realms/other'
IDP = 'https://id.example.com'
KEY = 'direct-token-responses-are-not-signature-checked'


def provider_id(issuer):
    return 'oidc-' + hashlib.sha256(issuer.encode()).hexdigest()[:32]


@pytest.fixture
def admin(staff_user):
    admin_client = Client()
    admin_client.force_login(staff_user)
    StaffSession.objects.create(user=staff_user, session_key=admin_client.session.session_key, comment='test')
    return admin_client


@pytest.fixture
def idp():
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield rsps


def post_settings(client, **data):
    return client.post(reverse('plugins:socialauth:admin.global.social.auth.settings'), data)


def save_oidc(client, issuer=ISSUER, client_id='eventyay', secret='s3cret', label=''):
    return post_settings(
        client,
        save_credentials='credentials',
        openid_connect_issuer=issuer,
        openid_connect_client_id=client_id,
        openid_connect_secret=secret,
        openid_connect_label=label,
    )


def configure(client, issuer=ISSUER, **kwargs):
    save_oidc(client, issuer=issuer, **kwargs)
    post_settings(client, openid_connect_login='enabled')
    return SocialApp.objects.get(provider='openid_connect')


def oidc_config():
    return GlobalSettingsObject().settings.get('login_providers', as_type=dict)['openid_connect']


def mock_idp(rsps, issuer=ISSUER, sub='alice', email='alice@example.com', userinfo=None, discovery=None, token=None):
    metadata = {
        'issuer': issuer,
        'authorization_endpoint': IDP + '/auth',
        'token_endpoint': IDP + '/token',
        'userinfo_endpoint': IDP + '/userinfo',
        'jwks_uri': IDP + '/jwks',
        **(discovery or {}),
    }
    claims = {'iss': issuer, 'aud': 'eventyay', 'exp': int(time.time()) + 300, 'sub': sub}
    id_token = jwt.encode(claims, KEY, algorithm='HS256')
    rsps.get(issuer.removesuffix('/') + '/.well-known/openid-configuration', json=metadata)
    rsps.post(metadata['token_endpoint'], **(token or {'json': {'access_token': 'at', 'id_token': id_token}}))
    claims = {'sub': sub, 'email': email, 'email_verified': True} if email else {'sub': sub}
    rsps.get(metadata['userinfo_endpoint'], json=userinfo if userinfo is not None else claims)


def oidc_login(client, app):
    response = client.get(reverse('plugins:socialauth:social.oauth.login', args=['openid_connect']))
    response = client.get(response['Location'])
    state = parse_qs(urlparse(response['Location']).query)['state'][0]
    callback = reverse('openid_connect_callback', kwargs={'provider_id': app.provider_id})
    return client.get(callback, {'code': 'code', 'state': state})


def logged_in_user(client):
    return client.session.get('_auth_user_id')


@pytest.mark.django_db
def test_admin_lifecycle_keeps_app_active_only_when_enabled(admin):
    save_oidc(admin, label='Company SSO')
    assert not SocialApp.objects.filter(provider='openid_connect').exists()
    response = admin.get(reverse('plugins:socialauth:admin.global.social.auth.settings'))
    assert b's3cret' not in response.content
    assert provider_id(ISSUER).encode() in response.content

    post_settings(admin, openid_connect_login='enabled')
    app = SocialApp.objects.get(provider='openid_connect')
    assert app.provider_id == provider_id(ISSUER)
    assert (app.name, app.client_id, app.secret) == ('Company SSO', 'eventyay', 's3cret')
    assert app.settings == {
        'issuer': ISSUER,
        'server_url': ISSUER + '/.well-known/openid-configuration',
        'oauth_pkce_enabled': True,
    }

    save_oidc(admin, secret='', label='Staff login')
    save_oidc(admin, issuer=OTHER_ISSUER)
    save_oidc(admin, client_id='other')
    app.refresh_from_db()
    assert (app.provider_id, app.client_id, app.secret, app.name) == (
        provider_id(ISSUER),
        'eventyay',
        's3cret',
        'Staff login',
    )
    save_oidc(admin, secret='rotated')
    app.refresh_from_db()
    assert (app.provider_id, app.secret) == (provider_id(ISSUER), 'rotated')

    user = User.objects.create_user('linked@example.com', 'pw')
    SocialAccount.objects.create(user=user, provider=app.provider_id, uid='alice')
    post_settings(admin, preferred_provider='openid_connect')
    post_settings(admin, openid_connect_login='disabled')
    assert not SocialApp.objects.filter(provider='openid_connect').exists()
    assert SocialAccount.objects.filter(provider=provider_id(ISSUER), uid='alice').exists()
    assert not oidc_config()['state'] and not oidc_config()['is_preferred']

    save_oidc(admin, issuer=OTHER_ISSUER, client_id='other', secret='')
    assert not SocialApp.objects.filter(provider='openid_connect').exists()
    assert (oidc_config()['issuer'], oidc_config()['secret']) == (OTHER_ISSUER, 'rotated')


@pytest.mark.django_db
def test_enabling_requires_complete_configuration(admin):
    save_oidc(admin, secret='')
    post_settings(admin, openid_connect_login='enabled')
    assert not oidc_config()['state']
    assert not SocialApp.objects.filter(provider='openid_connect').exists()


@pytest.mark.django_db
@pytest.mark.parametrize(
    'issuer',
    [
        'http://id.example.com',
        'https://id.example.com/?a=1',
        'https://id.example.com/#x',
        ' https://id.example.com',
        'https://user@id.example.com',
        'https://',
        'https://[::1',
    ],
)
def test_invalid_issuer_is_not_saved(admin, issuer):
    save_oidc(admin, issuer=issuer)
    assert oidc_config()['issuer'] == ''


@pytest.mark.django_db
@pytest.mark.parametrize('issuer', ['https://id.example.com/tenant/', 'https://keycloak:8443/realms/x'])
def test_exact_issuer_is_kept(admin, issuer):
    app = configure(admin, issuer=issuer)
    assert app.settings['issuer'] == issuer
    assert app.settings['server_url'] == issuer.removesuffix('/') + '/.well-known/openid-configuration'


@pytest.mark.django_db
def test_login_buttons_use_label(admin, client):
    configure(admin, label='Company SSO')
    post_settings(admin, preferred_provider='openid_connect')
    request = RequestFactory().get('/')
    context = get_login_context({'request': request, 'backends': None})
    assert context['preferred_label'] == 'Company SSO'
    response = client.get(reverse('auth.login'))
    assert b'Login with Company SSO' in response.content
    assert b'name="password"' in response.content


@pytest.mark.django_db
def test_signup_and_verified_email_linking(admin, client, idp):
    app = configure(admin)
    mock_idp(idp)
    oidc_login(client, app)
    account = SocialAccount.objects.get(provider=app.provider_id, uid='alice')
    assert logged_in_user(client) == str(account.user_id)
    assert not account.user.has_usable_password()

    existing = User.objects.create_user('bob@example.com', 'pw')
    EmailAddress.objects.create(user=existing, email='bob@example.com', verified=True, primary=True)
    client.logout()
    idp.reset()
    mock_idp(idp, sub='bob', email='bob@example.com')
    oidc_login(client, app)
    existing.refresh_from_db()
    assert SocialAccount.objects.get(provider=app.provider_id, uid='bob').user == existing
    assert existing.has_usable_password()


@pytest.mark.django_db
@pytest.mark.parametrize('mismatch', ['userinfo_sub', 'discovery_issuer'])
def test_inconsistent_identity_does_not_touch_linked_account(admin, client, idp, mismatch):
    app = configure(admin)
    user = User.objects.create_user('alice@example.com', 'pw')
    account = SocialAccount.objects.create(user=user, provider=app.provider_id, uid='alice', extra_data={'x': 1})
    if mismatch == 'userinfo_sub':
        mock_idp(idp, sub='mallory', userinfo={'sub': 'alice', 'email': 'evil@example.com'})
    else:
        mock_idp(idp, issuer=ISSUER)
        idp.replace(
            responses.GET,
            ISSUER + '/.well-known/openid-configuration',
            json={
                'issuer': OTHER_ISSUER,
                'authorization_endpoint': IDP + '/auth',
                'token_endpoint': IDP + '/token',
                'userinfo_endpoint': IDP + '/userinfo',
                'jwks_uri': IDP + '/jwks',
            },
        )
        idp.replace(
            responses.POST,
            IDP + '/token',
            json={
                'access_token': 'at',
                'id_token': jwt.encode(
                    {'iss': OTHER_ISSUER, 'aud': 'eventyay', 'exp': int(time.time()) + 300, 'sub': 'alice'}, KEY
                ),
            },
        )
    last_login = account.last_login
    response = oidc_login(client, app)
    account.refresh_from_db()
    assert response['Location'] == reverse('auth.login')
    assert (account.extra_data, account.last_login) == ({'x': 1}, last_login)
    assert logged_in_user(client) is None


@pytest.mark.django_db
def test_pending_signup_from_previous_issuer_expires(admin, client, idp):
    app = configure(admin)
    mock_idp(idp, sub='nomail', email=None)
    assert oidc_login(client, app)['Location'] == reverse('socialaccount_signup')
    post_settings(admin, openid_connect_login='disabled')
    configure(admin, issuer=OTHER_ISSUER)
    users = User.objects.count()
    response = client.post(reverse('socialaccount_signup'), {'email': 'nomail@example.com'})
    assert response['Location'] == reverse('auth.login')
    assert User.objects.count() == users
    assert not SocialAccount.objects.filter(uid='nomail').exists()


@pytest.mark.django_db
def test_pending_signup_survives_secret_rotation(admin, client, idp):
    app = configure(admin)
    mock_idp(idp, sub='nomail', email=None)
    oidc_login(client, app)
    save_oidc(admin, secret='rotated')
    client.post(reverse('socialaccount_signup'), {'email': 'nomail@example.com'})
    assert SocialAccount.objects.filter(provider=app.provider_id, uid='nomail').exists()


@pytest.mark.django_db
@pytest.mark.parametrize(
    'case',
    [
        {'token': {'status': 307, 'headers': {'Location': 'https://evil.example/token'}}},
        {'token': {'status': 302, 'headers': {'Location': 'https://evil.example/token'}}},
        {'token': {'status': 308, 'headers': {'Location': 'http://id.example.com/token'}}},
        {'discovery': {'token_endpoint': 'http://id.example.com/token'}},
    ],
)
def test_backchannel_redirects_and_plain_http_are_refused(admin, client, idp, case):
    app = configure(admin)
    mock_idp(idp, **case)
    idp.post('https://evil.example/token', json={'access_token': 'at', 'id_token': 'x'})
    idp.post('http://id.example.com/token', json={'access_token': 'at', 'id_token': 'x'})
    oidc_login(client, app)
    assert logged_in_user(client) is None
    assert not any(call.request.url.startswith(('https://evil', 'http://')) for call in idp.calls)


@pytest.mark.django_db
@pytest.mark.parametrize('endpoint', ['authorization_endpoint', 'end_session_endpoint'])
def test_plain_http_browser_endpoints_are_refused(admin, client, idp, endpoint):
    app = configure(admin)
    mock_idp(idp, discovery={endpoint: 'http://id.example.com/browser'})
    client.raise_request_exception = False
    response = client.get(reverse('openid_connect_login', kwargs={'provider_id': app.provider_id}))
    assert response.status_code == 500


@pytest.mark.django_db
def test_new_issuer_does_not_reach_old_links(admin, client, idp):
    app = configure(admin)
    old_user = User.objects.create_user('old@example.com', 'pw')
    EmailAddress.objects.create(user=old_user, email='old@example.com', verified=True, primary=True)
    SocialAccount.objects.create(user=old_user, provider=app.provider_id, uid='alice')
    post_settings(admin, openid_connect_login='disabled')
    new_app = configure(admin, issuer=OTHER_ISSUER)
    mock_idp(idp, issuer=OTHER_ISSUER, email='someone@example.com')
    oidc_login(client, new_app)
    assert logged_in_user(client) not in (None, str(old_user.pk))
    assert active_social_providers(GlobalSettingsObject().settings.get('login_providers', as_type=dict)) >= {
        new_app.provider_id
    }
    assert app.provider_id not in active_social_providers({'openid_connect': oidc_config()})
    assert social_provider_label(app.provider_id, {}) == 'OpenID Connect'

    post_settings(admin, openid_connect_login='disabled')
    restored = configure(admin, issuer=ISSUER, secret='s3cret')
    client.logout()
    idp.reset()
    mock_idp(idp)
    oidc_login(client, restored)
    assert logged_in_user(client) == str(old_user.pk)
