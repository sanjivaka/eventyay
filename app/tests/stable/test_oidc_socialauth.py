"""Generic OpenID Connect login through stock allauth, with the IdP mocked at the HTTP layer."""

import base64
import hashlib
import time
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
import responses
from allauth.account.models import EmailAddress
from allauth.core import context
from allauth.socialaccount.models import SocialAccount, SocialApp
from django.test import Client, RequestFactory, TestCase
from django.urls import reverse

from eventyay.base.models import User
from eventyay.base.models.auth import StaffSession
from eventyay.base.settings import GlobalSettingsObject, GlobalSettingsObject_SettingsStore
from eventyay.eventyay_common.templatetags.auth_login_tags import get_login_context
from eventyay.plugins.socialauth.adapter import CustomSocialAccountAdapter
from eventyay.plugins.socialauth.oidc import active_social_providers, social_provider_label


ISSUER = 'https://id.example.com/realms/eventyay'
OTHER_ISSUER = 'https://id.example.com/realms/other'
IDP = 'https://id.example.com'
DISCOVERY = ISSUER + '/.well-known/openid-configuration'
KEY = 'direct-token-responses-are-not-signature-checked'


def provider_id(issuer=ISSUER, client_id='eventyay'):
    return 'oidc-' + hashlib.sha256(f'{issuer}\n{client_id}'.encode()).hexdigest()[:32]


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
    with TestCase.captureOnCommitCallbacks(execute=True):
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


def configure(client, **kwargs):
    post_settings(client, openid_connect_login='enabled')
    save_oidc(client, **kwargs)
    return managed_app()


def managed_app():
    return SocialApp.objects.get(provider='openid_connect', provider_id__startswith='oidc-')


def login_providers():
    return GlobalSettingsObject().settings.get('login_providers', as_type=dict)


def oidc_config():
    return login_providers()['openid_connect']


def mock_idp(
    rsps,
    issuer=ISSUER,
    client_id='eventyay',
    sub='alice',
    email='alice@example.com',
    userinfo=None,
    discovery=None,
    token=None,
):
    metadata = {
        'issuer': issuer,
        'authorization_endpoint': IDP + '/auth',
        'token_endpoint': IDP + '/token',
        'userinfo_endpoint': IDP + '/userinfo',
        'jwks_uri': IDP + '/jwks',
        **(discovery or {}),
    }
    claims = {'iss': issuer, 'aud': client_id, 'exp': int(time.time()) + 300, 'sub': sub}
    id_token = jwt.encode(claims, KEY, algorithm='HS256')
    rsps.get(issuer.removesuffix('/') + '/.well-known/openid-configuration', json=metadata)
    rsps.post(metadata['token_endpoint'], **(token or {'json': {'access_token': 'at', 'id_token': id_token}}))
    claims = {'sub': sub, 'email': email, 'email_verified': True} if email else {'sub': sub}
    rsps.get(metadata['userinfo_endpoint'], json=userinfo if userinfo is not None else claims)


def authorize(client):
    response = client.get(reverse('plugins:socialauth:social.oauth.login', args=['openid_connect']))
    response = client.get(response['Location'])
    return parse_qs(urlparse(response['Location']).query)


def callback(client, app, state):
    url = reverse('openid_connect_callback', kwargs={'provider_id': app.provider_id})
    return client.get(url, {'code': 'code', 'state': state})


def oidc_login(client, app):
    return callback(client, app, authorize(client)['state'][0])


def logged_in_user(client):
    return client.session.get('_auth_user_id')


def requested_urls(rsps):
    return [call.request.url for call in rsps.calls]


@pytest.mark.django_db
def test_admin_lifecycle(admin):
    settings_url = reverse('plugins:socialauth:admin.global.social.auth.settings')
    post_settings(admin, openid_connect_login='enabled')
    assert not SocialApp.objects.filter(provider='openid_connect').exists()
    assert b'Requires keys to be configured' in admin.get(settings_url).content

    save_oidc(admin, label='Company SSO')
    app = managed_app()
    assert app.provider_id == provider_id()
    assert (app.name, app.client_id, app.secret) == ('Company SSO', 'eventyay', 's3cret')
    assert app.settings == {
        'issuer': ISSUER,
        'server_url': DISCOVERY,
        'oauth_pkce_enabled': True,
    }
    content = admin.get(settings_url).content
    assert b's3cret' not in content
    assert b'Leave blank to keep the saved secret' in content
    assert provider_id().encode() in content  # redirect URI to register

    # A blank secret keeps the saved one for the unchanged registration.
    save_oidc(admin, secret='', label='Staff login')
    app.refresh_from_db()
    assert (app.secret, app.name) == ('s3cret', 'Staff login')
    save_oidc(admin, secret='rotated')
    app.refresh_from_db()
    assert (app.provider_id, app.secret) == (provider_id(), 'rotated')

    user = User.objects.create_user('linked@example.com', 'pw')
    SocialAccount.objects.create(user=user, provider=app.provider_id, uid='alice')
    post_settings(admin, preferred_provider='openid_connect')
    post_settings(admin, openid_connect_login='disabled')
    assert not SocialApp.objects.filter(provider='openid_connect').exists()
    assert SocialAccount.objects.filter(provider=provider_id(), uid='alice').exists()
    assert not oidc_config()['state'] and not oidc_config()['is_preferred']
    post_settings(admin, openid_connect_login='enabled')
    assert managed_app().provider_id == provider_id()


@pytest.mark.django_db
@pytest.mark.parametrize(('issuer', 'client_id'), [(OTHER_ISSUER, 'eventyay'), (ISSUER, 'different-client')])
def test_secret_is_not_reused_for_a_new_registration(admin, issuer, client_id):
    app = configure(admin)
    response = save_oidc(admin, issuer=issuer, client_id=client_id, secret='')
    assert response.status_code == 302
    app.refresh_from_db()
    assert (oidc_config()['issuer'], oidc_config()['client_id']) == (ISSUER, 'eventyay')
    assert (app.provider_id, app.secret) == (provider_id(), 's3cret')

    save_oidc(admin, issuer=issuer, client_id=client_id, secret='new')
    app.refresh_from_db()
    assert (app.provider_id, app.secret) == (provider_id(issuer, client_id), 'new')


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
        'https://id.example.com:0',
        'https://id.example.com:99999',
    ],
)
def test_invalid_issuer_is_not_saved(admin, issuer):
    post_settings(admin, openid_connect_login='enabled')
    save_oidc(admin, issuer=issuer)
    assert oidc_config()['issuer'] == ''
    assert not SocialApp.objects.filter(provider='openid_connect').exists()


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

    # The IdP is trusted: a verified email signs in to the existing account with that address.
    existing = User.objects.create_user('bob@example.com', 'pw')
    EmailAddress.objects.create(user=existing, email='bob@example.com', verified=True, primary=True)
    client.logout()
    idp.reset()
    mock_idp(idp, sub='bob', email='bob@example.com')
    oidc_login(client, app)
    existing.refresh_from_db()
    assert SocialAccount.objects.get(provider=app.provider_id, uid='bob').user == existing
    assert logged_in_user(client) == str(existing.pk)
    assert existing.has_usable_password()


@pytest.mark.django_db
def test_inconsistent_identity_does_not_touch_linked_account(admin, client, idp):
    app = configure(admin)
    user = User.objects.create_user('alice@example.com', 'pw')
    account = SocialAccount.objects.create(user=user, provider=app.provider_id, uid='alice', extra_data={'x': 1})
    mock_idp(idp, sub='mallory', userinfo={'sub': 'alice', 'email': 'evil@example.com'})
    response = oidc_login(client, app)
    account.refresh_from_db()
    assert response['Location'] == reverse('auth.login')
    assert account.extra_data == {'x': 1}
    assert logged_in_user(client) is None


@pytest.mark.django_db
def test_in_flight_callback_for_retired_registration_is_rejected_before_account_update(admin, client, idp):
    app = configure(admin)
    user = User.objects.create_user('alice@example.com', 'pw')
    account = SocialAccount.objects.create(user=user, provider=app.provider_id, uid='alice', extra_data={'x': 1})
    mock_idp(idp)
    state = authorize(client)['state'][0]
    # The request already holds the old app while the registration changes underneath it.
    providers = login_providers()
    providers['openid_connect']['issuer'] = OTHER_ISSUER
    GlobalSettingsObject().settings.set('login_providers', providers)

    response = callback(client, app, state)
    account.refresh_from_db()
    assert response['Location'] == reverse('auth.login')
    assert account.extra_data == {'x': 1}
    assert logged_in_user(client) is None


@pytest.mark.django_db
def test_callback_for_replaced_registration_is_not_routed(admin, client, idp):
    app = configure(admin)
    mock_idp(idp)
    state = authorize(client)['state'][0]
    save_oidc(admin, issuer=OTHER_ISSUER)
    assert callback(client, app, state).status_code == 404
    assert IDP + '/token' not in requested_urls(idp)


@pytest.mark.django_db
def test_pending_signup_from_retired_registration_is_rejected(admin, client, idp):
    app = configure(admin)
    mock_idp(idp, sub='nomail', email=None)
    assert oidc_login(client, app)['Location'] == reverse('socialaccount_signup')
    save_oidc(admin, issuer=OTHER_ISSUER)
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
@pytest.mark.parametrize(('issuer', 'client_id'), [(OTHER_ISSUER, 'eventyay'), (ISSUER, 'other-client')])
def test_new_registration_does_not_reach_old_links(admin, client, idp, issuer, client_id):
    app = configure(admin)
    old_user = User.objects.create_user('old@example.com', 'pw')
    EmailAddress.objects.create(user=old_user, email='old@example.com', verified=True, primary=True)
    SocialAccount.objects.create(user=old_user, provider=app.provider_id, uid='alice')

    new_app = configure(admin, issuer=issuer, client_id=client_id, secret='new')
    assert new_app.pk == app.pk and new_app.provider_id == provider_id(issuer, client_id)
    assert active_social_providers(login_providers()) >= {new_app.provider_id}
    assert app.provider_id not in active_social_providers(login_providers())
    assert social_provider_label(app.provider_id, {}) == 'OpenID Connect'
    mock_idp(idp, issuer=issuer, client_id=client_id, email='someone@example.com')
    oidc_login(client, new_app)
    assert logged_in_user(client) not in (None, str(old_user.pk))

    restored = configure(admin, secret='s3cret')
    client.logout()
    idp.reset()
    mock_idp(idp)
    oidc_login(client, restored)
    assert logged_in_user(client) == str(old_user.pk)


@pytest.mark.django_db
@pytest.mark.parametrize(
    'case',
    [
        {'token': {'status': 307, 'headers': {'Location': 'https://evil.example/token'}}},
        {'token': {'status': 302, 'headers': {'Location': 'https://evil.example/token'}}},
        {'token': {'status': 308, 'headers': {'Location': 'http://id.example.com/token'}}},
        {'discovery': {'token_endpoint': 'http://id.example.com/token'}},
        {'discovery': {'userinfo_endpoint': 'http://id.example.com/userinfo'}},
    ],
)
def test_backchannel_redirects_and_plain_http_are_refused(admin, client, idp, case):
    app = configure(admin)
    mock_idp(idp, **case)
    idp.post('https://evil.example/token', json={'access_token': 'at', 'id_token': 'x'})
    idp.post('http://id.example.com/token', json={'access_token': 'at', 'id_token': 'x'})
    response = client.get(reverse('openid_connect_login', kwargs={'provider_id': app.provider_id}))
    if 'token' in case:
        response = callback(client, app, parse_qs(urlparse(response['Location']).query)['state'][0])
        assert IDP + '/token' in requested_urls(idp)
    assert response['Location'] == reverse('auth.login')
    assert logged_in_user(client) is None
    assert not any(url.startswith(('https://evil', 'http://')) for url in requested_urls(idp))


@pytest.mark.django_db
@pytest.mark.parametrize(
    'discovery',
    [
        {'authorization_endpoint': 'http://id.example.com/auth'},
        {'end_session_endpoint': 'http://id.example.com/logout'},
        {'authorization_endpoint': 'https://[::1/auth'},
        {'authorization_endpoint': None},
        {'issuer': OTHER_ISSUER},
    ],
)
def test_untrusted_discovery_is_rejected_before_endpoints_are_used(admin, client, idp, discovery):
    app = configure(admin)
    mock_idp(idp, discovery=discovery)
    response = client.get(reverse('openid_connect_login', kwargs={'provider_id': app.provider_id}))
    assert response['Location'] == reverse('auth.login')
    assert requested_urls(idp) == [DISCOVERY]


@pytest.mark.django_db
@pytest.mark.parametrize('body', [{'json': ['not', 'an', 'object']}, {'body': 'not json'}])
def test_malformed_discovery_is_rejected(admin, client, idp, body):
    app = configure(admin)
    idp.get(DISCOVERY, **body)
    response = client.get(reverse('openid_connect_login', kwargs={'provider_id': app.provider_id}))
    assert response['Location'] == reverse('auth.login')


@pytest.mark.django_db
def test_discovery_changed_before_callback_is_rejected_before_token_request(admin, client, idp):
    # Allauth fetches discovery for the callback outside its own error handler.
    app = configure(admin)
    mock_idp(idp)
    state = authorize(client)['state'][0]
    idp.reset()
    mock_idp(idp, discovery={'issuer': OTHER_ISSUER, 'token_endpoint': 'https://evil.example/token'})
    response = callback(client, app, state)
    assert response['Location'] == reverse('auth.login')
    assert requested_urls(idp) == [DISCOVERY]
    assert logged_in_user(client) is None
    assert not SocialAccount.objects.filter(provider=app.provider_id).exists()


@pytest.mark.django_db
def test_other_provider_sessions_are_unchanged():
    request = RequestFactory().get('/')
    request.resolver_match = None
    with context.request_context(request):
        session = CustomSocialAccountAdapter().get_requests_session()
    assert session.hooks['response'] == []


@pytest.mark.django_db
def test_pkce_verifier_is_sent_to_token_endpoint(admin, client, idp):
    app = configure(admin)
    mock_idp(idp)
    params = authorize(client)
    callback(client, app, params['state'][0])
    token_request = next(call.request for call in idp.calls if call.request.url == IDP + '/token')
    verifier = parse_qs(token_request.body)['code_verifier'][0]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    assert params['code_challenge_method'] == ['S256']
    assert params['code_challenge'] == [challenge]
    assert logged_in_user(client) is not None


@pytest.mark.django_db
def test_unrelated_openid_connect_apps_are_never_changed(admin, client, idp):
    unrelated = SocialApp.objects.create(
        provider='openid_connect',
        provider_id='corporate',
        client_id='eventyay',
        secret='theirs',
        settings={'server_url': 'https://other.example'},
    )
    app = configure(admin)
    mock_idp(idp)
    oidc_login(client, app)
    assert logged_in_user(client) is not None
    post_settings(admin, openid_connect_login='disabled')
    unrelated.refresh_from_db()
    assert (unrelated.provider_id, unrelated.secret) == ('corporate', 'theirs')
    assert list(SocialApp.objects.filter(provider='openid_connect')) == [unrelated]


@pytest.mark.django_db
def test_duplicate_managed_apps_fail_safely(admin):
    app = configure(admin)
    duplicate = SocialApp.objects.create(
        provider='openid_connect', provider_id='oidc-' + 'f' * 32, client_id='x', secret='dup'
    )
    for data in [{'openid_connect_login': 'disabled'}, {'openid_connect_login': 'enabled'}]:
        post_settings(admin, **data)
    save_oidc(admin, secret='rotated')
    app.refresh_from_db()
    duplicate.refresh_from_db()
    assert (app.secret, duplicate.secret) == ('s3cret', 'dup')
    assert oidc_config()['state'] and oidc_config()['secret'] == 's3cret'


@pytest.mark.django_db
def test_settings_write_failure_rolls_back_social_app(admin, monkeypatch):
    app = configure(admin)
    save = GlobalSettingsObject_SettingsStore.save

    def fail_after_save(row, *args, **kwargs):
        save(row, *args, **kwargs)
        raise RuntimeError('settings write failed')

    monkeypatch.setattr(GlobalSettingsObject_SettingsStore, 'save', fail_after_save)
    with pytest.raises(RuntimeError, match='settings write failed'):
        save_oidc(admin, secret='rotated')
    monkeypatch.undo()
    app.refresh_from_db()
    GlobalSettingsObject().settings.flush()
    assert app.secret == oidc_config()['secret'] == 's3cret'


@pytest.mark.django_db
def test_preference_only_does_not_save_social_app(admin, monkeypatch):
    configure(admin)

    def unexpected_save(*args, **kwargs):
        pytest.fail('A preference change attempted to save a SocialApp')

    monkeypatch.setattr(SocialApp, 'save', unexpected_save)
    assert post_settings(admin, preferred_provider='openid_connect').status_code == 302
    assert oidc_config()['is_preferred'] is True
