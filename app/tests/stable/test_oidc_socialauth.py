import json
import time as import_time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
import responses
from allauth.account.models import EmailAddress
from allauth.socialaccount.adapter import get_adapter
from allauth.socialaccount.models import SocialAccount, SocialApp, SocialToken
from allauth.socialaccount.signals import pre_social_login
from bs4 import BeautifulSoup
from django.apps import apps
from django.contrib.messages.storage.fallback import FallbackStorage
from django.core.exceptions import ValidationError
from django.db import OperationalError, close_old_connections, connections, transaction
from django.template.loader import render_to_string
from django.test import Client, RequestFactory
from django.urls import reverse
from django.utils.timezone import now
from django_scopes import scopes_disabled
from redis import Redis

from eventyay.base.models import User
from eventyay.base.models import cache as model_cache
from eventyay.base.settings import GlobalSettingsObject, GlobalSettingsObject_SettingsStore
from eventyay.eventyay_common.views.account.basic import get_social_account_provider_label
from eventyay.plugins.socialauth.views import SocialLoginView, configuration_revision, normalize_login_providers


# Request Django's app-scoped flush so PostgreSQL can also clear related tables
# created by migrations outside the current model registry.
transactional_oidc = pytest.mark.django_db(
    transaction=True, available_apps=[app.name for app in apps.get_app_configs()]
)


@pytest.fixture(autouse=True)
def oidc_test_settings(settings, monkeypatch):
    settings.COMPRESS_ENABLED = False
    settings.COMPRESS_PRECOMPILERS = []
    # The test-only channel-layer Redis shortcut requires an async loop.
    # The transactional cases use the real synchronous Redis connection.
    monkeypatch.setattr(model_cache, 'sredis', lambda key: Redis.from_url(settings.REDIS_URL))
    with scopes_disabled():
        yield


@pytest.fixture
def preferred_login_providers():
    GlobalSettingsObject().settings.set(
        'login_providers',
        {
            'mediawiki': {
                'state': False,
                'client_id': '',
                'secret': '',
                'is_preferred': False,
            },
            'github': {
                'state': True,
                'client_id': 'github-client',
                'secret': 'github-secret',
                'is_preferred': True,
            },
            'google': {
                'state': True,
                'client_id': 'google-client',
                'secret': 'google-secret',
                'is_preferred': False,
            },
        },
    )


def saved_providers():
    gs = GlobalSettingsObject()
    gs.settings.flush()
    return gs.settings.get('login_providers', as_type=dict)


def save_settings(rf, data, revision=None):
    view = SocialLoginView()
    if revision is None:
        revision = configuration_revision(normalize_login_providers(saved_providers()))
    view.save_login_providers(rf.post('/', {**data, 'configuration_revision': revision}))


def credentials(issuer, secret='secret'):
    return {
        'save_credentials': 'credentials',
        'openid_connect_issuer': issuer,
        'openid_connect_client_id': 'client',
        'openid_connect_secret': secret,
    }


def configure_oidc(rf, issuer='https://id.example/realm'):
    save_settings(rf, {'openid_connect_login': 'enabled'})
    save_settings(rf, credentials(issuer))
    return SocialApp.objects.get(provider='openid_connect', provider_id='openid_connect')


def form_revision(client, url):
    form = BeautifulSoup(client.get(url).content, 'html.parser')
    return form.select_one('[name=configuration_revision]')['value']


def submit_form(client, url, data, **kwargs):
    return client.post(url, {**data, 'configuration_revision': form_revision(client, url)}, **kwargs)


@pytest.mark.django_db
@pytest.mark.parametrize(
    'issuer',
    [
        '',
        'id.example',
        'http://id.example',
        'https:///realm',
        'https://[broken',
        'https://invalid host.example',
        'https://id.example/#',
        'https://id.example:70000',
        'https://user:pass@id.example',
        'https://id.example/realm?foo=bar',
    ],
)
def test_invalid_oidc_issuer_rolls_back_credentials(rf, issuer):
    save_settings(rf, {'openid_connect_login': 'enabled'})
    view = SocialLoginView()
    request = rf.post(
        '/',
        {
            'configuration_revision': configuration_revision(saved_providers()),
            'save_credentials': 'credentials',
            'openid_connect_issuer': issuer,
            'openid_connect_client_id': 'client',
            'openid_connect_secret': 'secret',
            'github_client_id': 'client',
            'github_secret': 'secret',
        },
    )
    request.session = {}
    request._messages = FallbackStorage(request)
    view.post(request)
    assert any('issuer URL' in str(msg) for msg in request._messages)
    assert not SocialApp.objects.filter(provider__in=['github', 'openid_connect']).exists()
    assert not saved_providers()['github']['client_id']


@pytest.mark.django_db
@pytest.mark.parametrize('change', ['issuer', 'client'])
def test_oidc_credential_rotation_and_stale_forms(rf, change):
    first, second = 'https://first.example', 'https://second.example'
    app = configure_oidc(rf, first)
    alice = User.objects.create_user('alice@example.org', 'test')
    link = SocialAccount.objects.create(user=alice, provider=app.provider_id, uid='alice')
    token = SocialToken.objects.create(account=link, app=app, token='old-token')
    old_revision = configuration_revision(saved_providers())
    save_settings(rf, credentials(first, secret='rotated'))
    app.refresh_from_db()
    assert app.secret == 'rotated'
    assert SocialAccount.objects.filter(pk=link.pk).exists()
    with pytest.raises(ValidationError, match='Reload'):
        save_settings(rf, credentials(first), old_revision)
    with pytest.raises(ValidationError, match='Reload'):
        save_settings(rf, {'openid_connect_login': 'disabled'}, old_revision)
    before_switch = configuration_revision(saved_providers())
    replacement = (
        credentials(second) if change == 'issuer' else {**credentials(first), 'openid_connect_client_id': 'replacement'}
    )
    save_settings(rf, replacement)
    app.refresh_from_db()
    assert app.provider_id != 'openid_connect'
    assert SocialAccount.objects.filter(pk=link.pk).exists()
    assert not SocialToken.objects.filter(pk=token.pk).exists()
    with pytest.raises(ValidationError, match='Reload'):
        save_settings(rf, credentials(first), before_switch)
    assert app.settings['server_url'] == replacement['openid_connect_issuer']
    assert app.client_id == replacement['openid_connect_client_id']
    save_settings(rf, credentials(first))
    app.refresh_from_db()
    assert app.provider_id != link.provider
    assert SocialAccount.objects.filter(pk=link.pk).exists()


@pytest.mark.django_db
@responses.activate
def test_unreachable_issuer_leaves_previous_link_and_rejects_unknown_provider(client, rf):
    app = configure_oidc(rf)
    user = User.objects.create_user('original@example.org', 'test')
    link = SocialAccount.objects.create(user=user, provider=app.provider_id, uid='original')
    issuer = 'https://unreachable.example'
    save_settings(rf, credentials(issuer))
    app.refresh_from_db()
    responses.get(issuer + '/.well-known/openid-configuration', status=503)
    assert client.get(reverse('openid_connect_login', args=[app.provider_id])).url == reverse('auth.login')
    for identifier in ('github', 'oidc-' + '0' * 32):
        callback = reverse('openid_connect_callback', args=[identifier])
        assert client.get(callback, {'state': 'unknown'}).status_code == 404
    assert SocialAccount.objects.filter(pk=link.pk, user=user, provider=link.provider).exists()


@pytest.mark.django_db
@responses.activate
def test_admin_switch_and_return_through_oidc_callback(client, settings):
    settings.COMPRESS_ENABLED = False
    admin = User.objects.create_user('admin@example.org', 'test', is_staff=True)
    alice = User.objects.create_user('alice@example.org', 'test')
    EmailAddress.objects.create(user=alice, email=alice.email, primary=True, verified=True)
    github = SocialAccount.objects.create(user=alice, provider='github', uid='alice')
    url = reverse('plugins:socialauth:admin.global.social.auth.settings')
    for realm in ['first', 'second']:
        issuer = f'https://id.example/realms/{realm}'
        client.force_login(admin)
        admin.staffsession_set.create(date_start=now(), session_key=client.session.session_key)
        if realm == 'first':
            submit_form(client, url, {'openid_connect_login': 'enabled'})
        saved = submit_form(
            client,
            url,
            {
                'save_credentials': 'credentials',
                'openid_connect_display_name': 'APC Login' if realm == 'second' else '',
                'openid_connect_issuer': issuer,
                'openid_connect_client_id': 'client',
                'openid_connect_secret': 'secret',
            },
            follow=True,
        )
        callback = BeautifulSoup(saved.content, 'html.parser').select_one('#oidc-issuer').parent.code.text
        client.logout()
        responses.get(
            issuer + '/.well-known/openid-configuration',
            json={
                'issuer': issuer,
                'authorization_endpoint': issuer + '/authorize',
                'token_endpoint': issuer + '/token',
                'userinfo_endpoint': issuer + '/userinfo',
            },
        )
        responses.post(issuer + '/token', json={'access_token': 'test-token', 'token_type': 'Bearer'})
        responses.get(
            issuer + '/userinfo',
            json={
                'email': alice.email,
                'email_verified': True,
                'sub': realm,
                'preferred_username': 'oidc-user',
            },
        )
        if realm == 'second':
            assert client.get(reverse('openid_connect_callback', args=['openid_connect'])).status_code == 404
            assert 'Login with APC Login' in client.get(reverse('auth.login')).text
            request = RequestFactory().get('/')
            provider = get_adapter().get_provider(request, SocialApp.objects.get(provider='openid_connect').provider_id)
            login = provider.sociallogin_from_response(
                request,
                {
                    'userinfo': {'sub': 'first', 'email': alice.email, 'email_verified': False},
                },
            )
            login.lookup()
            assert not login.is_existing
        start = client.get(reverse('plugins:socialauth:social.oauth.login', args=['openid_connect']))
        authorization = client.get(start.url)
        params = parse_qs(urlparse(authorization.url).query)
        assert params['redirect_uri'] == [callback]
        client.get(urlparse(callback).path, {'code': 'test-code', 'state': params['state'][0]})
        assert int(client.session['_auth_user_id']) == alice.pk
        links = SocialAccount.objects.filter(user=alice).exclude(pk=github.pk)
        assert set(links.values_list('uid', flat=True)) == ({'first'} if realm == 'first' else {'first', 'second'})

        assert get_social_account_provider_label(alice) == ('APC Login' if realm == 'second' else 'OpenID Connect')

    assert SocialAccount.objects.filter(pk=github.pk).exists()
    client.force_login(admin)
    session = client.session
    session['eventyay_auth_login_time'] = import_time.time()
    session.save()
    admin.staffsession_set.create(date_start=now(), session_key=session.session_key)
    detail = reverse('eventyay_admin:admin.users.edit', kwargs={'id': alice.pk})
    for status in ('Active', 'Inactive provider'):
        response = client.get(detail)
        page = BeautifulSoup(response.content, 'html.parser')
        row = page.find('td', string='APC Login').parent
        assert row.select_one('.label').get_text(strip=True) == status
        assert 'oidc-user' in row.get_text()
        assert (
            next(item for item in response.context['connected_accounts'] if item['provider_label'] == 'APC Login')[
                'email'
            ]
            == alice.email
        )
        if status == 'Active':
            submit_form(client, url, {'openid_connect_login': 'disabled'})
    assert not SocialApp.objects.filter(provider='openid_connect').exists()
    submit_form(client, url, {'openid_connect_login': 'enabled'})
    assert SocialApp.objects.get(provider='openid_connect').settings['server_url'] == issuer


@pytest.mark.django_db
def test_malformed_oidc_settings_leave_login_and_admin_available(client, preferred_login_providers):
    gs = GlobalSettingsObject()
    providers = gs.settings.get('login_providers', as_type=dict)
    unknown = {'client_id': 'preserved', 'secret': 'unknown-secret'}
    gs.settings.set(
        'login_providers',
        {
            **providers,
            'openid_connect': 'disabled',
            'google': 'disabled',
            'twitter': unknown,
        },
    )
    assert 'Login with Github' in client.get(reverse('auth.login')).text
    admin = User.objects.create_user('admin@example.org', 'test', is_staff=True)
    client.force_login(admin)
    admin.staffsession_set.create(date_start=now(), session_key=client.session.session_key)
    page = client.get(reverse('plugins:socialauth:admin.global.social.auth.settings'))
    assert page.status_code == 200
    repaired = page.context['login_providers']
    assert not repaired['openid_connect']['state']
    assert repaired['github'] == providers['github']
    assert not repaired['google']['state']
    assert 'twitter' not in repaired
    assert 'unknown-secret' not in page.text
    url = reverse('plugins:socialauth:admin.global.social.auth.settings')
    response = submit_form(client, url, {'preferred_provider': 'none', 'save_credentials': 'credentials'})
    assert response.status_code == 302
    assert saved_providers()['github']['client_id'] == providers['github']['client_id']
    assert not saved_providers()['github']['is_preferred']
    assert saved_providers()['twitter'] == unknown
    assert saved_providers()['google'] == 'disabled'
    assert saved_providers()['openid_connect'] == 'disabled'


@pytest.mark.django_db
@pytest.mark.parametrize('enabled', [True, False])
def test_admin_context_ignores_malformed_provider(rf, enabled):
    providers = {'google': 'disabled', 'github': {'state': enabled, 'is_preferred': True}}
    GlobalSettingsObject().settings.set('login_providers', providers)
    view = SocialLoginView()
    view.setup(rf.get('/'))
    context = view.get_context_data()
    assert context['any_preferred'] is enabled
    assert context['oidc_callback'] == view.request.build_absolute_uri(
        reverse('openid_connect_callback', args=['openid_connect'])
    )


def change_oidc_configuration(rf, issuer, change):
    if change == 'client':
        save_settings(rf, {**credentials(issuer), 'openid_connect_client_id': 'new-client'})
    elif change == 'issuer':
        save_settings(rf, credentials('https://second.example'))
    elif change == 'reenable':
        save_settings(rf, {'openid_connect_login': 'disabled'})
        save_settings(rf, {'openid_connect_login': 'enabled'})
    else:
        save_settings(rf, credentials(issuer, 'rotated'))
        if change == 'restore':
            save_settings(rf, credentials(issuer))


@pytest.mark.django_db
@pytest.mark.parametrize('change', ['issuer', 'client', 'secret', 'restore', 'reenable'])
@responses.activate
def test_pending_oidc_signup_uses_current_account_provider(client, rf, settings, change):
    settings.EVENTYAY_REGISTRATION = True
    app = configure_oidc(rf)
    SocialApp.objects.create(provider='openid_connect', provider_id='corporate-sso', client_id='client')
    signup = reverse('socialaccount_signup')
    responses.post('https://id.example/token', json={'access_token': 'token'})
    responses.get('https://id.example/userinfo', json={'sub': 'new-user'})

    def start_signup(app):
        callback, state = oidc_authorization(client, app.settings['server_url'], app)
        response = client.get(callback, {'code': 'code', 'state': state})
        assert response.url == signup

    start_signup(app)
    change_oidc_configuration(rf, app.settings['server_url'], change)
    assert client.post(signup, {'email': 'new@example.org'}).url == reverse('auth.login')
    assert 'socialaccount_sociallogin' not in client.session
    assert not SocialAccount.objects.filter(uid='new-user').exists()
    app = SocialApp.objects.exclude(provider_id='corporate-sso').get(provider='openid_connect')
    start_signup(app)
    response = client.get(signup)
    assert response.status_code == 200
    assert response.context_data['form'].sociallogin.account.provider == app.provider_id
    client.post(signup, {'email': 'new@example.org'})
    assert SocialAccount.objects.get(uid='new-user').provider == app.provider_id


@pytest.mark.django_db
@pytest.mark.parametrize('change', ['issuer', 'client', 'secret', 'restore', 'reenable'])
@responses.activate
def test_old_callback_state_expires_before_token_exchange(client, rf, change):
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    callback, state = oidc_authorization(client, issuer, app)
    change_oidc_configuration(rf, issuer, change)
    assert client.get(callback, {'code': 'code', 'state': state}).url == reverse('auth.login')
    assert len(responses.calls) == 1  # Authorization discovery only.
    assert not SocialAccount.objects.filter(provider=app.provider_id).exists()


@pytest.mark.django_db
@responses.activate
def test_github_callback_keeps_existing_provider_behaviour(client, rf):
    save_settings(
        rf,
        {
            'save_credentials': 'credentials',
            'github_client_id': 'github-client',
            'github_secret': 'github-secret',
        },
    )
    save_settings(rf, {'github_login': 'enabled'})
    user = User.objects.create_user('github-user@example.org', 'test')
    EmailAddress.objects.create(user=user, email=user.email, primary=True, verified=True)
    responses.post('https://github.com/login/oauth/access_token', json={'access_token': 'token'})
    responses.get('https://api.github.com/user', json={'email': user.email, 'id': 123, 'login': 'github-user'})
    responses.get(
        'https://api.github.com/user/emails',
        json=[
            {'email': user.email, 'primary': True, 'verified': True},
        ],
    )
    start = client.get(reverse('github_login'))
    state = parse_qs(urlparse(start.url).query)['state'][0]
    client.get(reverse('github_callback'), {'code': 'code', 'state': state})
    assert int(client.session['_auth_user_id']) == user.pk
    assert SocialAccount.objects.get(provider='github', uid='123').extra_data['login'] == 'github-user'


@pytest.mark.django_db
@pytest.mark.parametrize('endpoint', ['openid_connect_logout', 'openid_connect_backchannel_logout'])
@responses.activate
def test_managed_oidc_does_not_enable_allauth_logout_endpoints(client, rf, endpoint):
    app = configure_oidc(rf)
    response = client.post(reverse(endpoint, args=[app.provider_id]))
    assert response.status_code in (400, 404)
    assert not responses.calls


@pytest.mark.django_db
def test_label_only_edit_keeps_secret_and_stale_forms_expire_after_restore(rf):
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    old_revision = configuration_revision(saved_providers())
    label_edit = {**credentials(issuer, ''), 'openid_connect_display_name': 'New label'}
    save_settings(rf, label_edit)
    app.refresh_from_db()
    assert app.secret == 'secret'
    assert saved_providers()['openid_connect']['display_name'] == 'New label'
    save_settings(rf, {**label_edit, 'openid_connect_display_name': ''})
    with pytest.raises(ValidationError, match='Reload'):
        save_settings(rf, label_edit, old_revision)
    with pytest.raises(ValidationError, match='client ID and secret'):
        save_settings(rf, credentials('https://second.example', ''))


@pytest.mark.django_db
@pytest.mark.parametrize('preferred', [True, False])
def test_checkout_modal_uses_oidc_label(rf, preferred):
    save_settings(rf, {'openid_connect_login': 'enabled'})
    assert 'Login with OpenID Connect' not in render_to_string(
        'pretixpresale/fragment_modals.html', request=rf.get('/')
    )
    save_settings(
        rf,
        {
            **credentials('https://id.example/realm'),
            'openid_connect_display_name': 'Company login',
            'preferred_provider': 'openid_connect' if preferred else 'none',
        },
    )
    html = render_to_string('pretixpresale/fragment_modals.html', request=rf.get('/'))
    assert 'Login with Company login' in html


@pytest.mark.django_db
def test_admin_context_normalizes_without_rewriting_saved_settings(rf):
    GlobalSettingsObject().settings.set('login_providers', {'openid_connect': {'display_name': 'Latest'}})
    view = SocialLoginView()
    view.setup(rf.get('/'))
    assert view.get_context_data()['login_providers']['openid_connect']['display_name'] == 'Latest'
    assert saved_providers() == {'openid_connect': {'display_name': 'Latest'}}


@pytest.mark.django_db
def test_other_oidc_app_is_not_adopted_or_deleted(rf):
    other = SocialApp.objects.create(
        provider='openid_connect',
        provider_id='corporate-sso',
        client_id='client',
        secret='other-secret',
        settings={'server_url': 'https://other.example', 'scope': ['openid']},
    )
    original = (other.provider_id, other.client_id, other.secret, other.settings)
    user = User.objects.create_user('other@example.org', 'test')
    link = SocialAccount.objects.create(user=user, provider=other.provider_id, uid='same-sub')
    managed = configure_oidc(rf)
    assert managed.pk != other.pk
    managed.settings['scope'] = ['openid', 'email']
    managed.save()
    save_settings(rf, credentials('https://id.example/realm', 'rotated'))
    managed.refresh_from_db()
    assert managed.settings['scope'] == ['openid', 'email']
    save_settings(rf, credentials('https://second.example'))
    save_settings(rf, {'openid_connect_login': 'disabled'})
    assert not SocialApp.objects.filter(pk=managed.pk).exists()
    save_settings(rf, {'openid_connect_login': 'enabled'})
    other.refresh_from_db()
    assert (other.provider_id, other.client_id, other.secret, other.settings) == original
    assert SocialAccount.objects.filter(pk=link.pk).exists()


@pytest.mark.django_db
def test_ambiguous_oidc_id_is_not_modified(rf):
    managed = configure_oidc(rf)
    other = SocialApp.objects.create(
        provider='openid_connect',
        provider_id=managed.provider_id,
        client_id='other',
        secret='other',
        settings={'server_url': 'https://other.example'},
    )
    with pytest.raises(ValidationError, match='ambiguous'):
        save_settings(rf, {'openid_connect_login': 'disabled'})
    with pytest.raises(ValidationError, match='ambiguous'):
        save_settings(rf, credentials('https://second.example'))
    assert SocialApp.objects.filter(pk__in=[managed.pk, other.pk]).count() == 2
    assert saved_providers()['openid_connect']['state']


@pytest.mark.django_db
def test_replacement_app_with_identical_settings_is_not_adopted(rf):
    managed = configure_oidc(rf)
    user = User.objects.create_user('independent@example.org', 'test')
    link = SocialAccount.objects.create(user=user, provider=managed.provider_id, uid='subject')
    managed.delete()
    other = SocialApp.objects.create(
        provider=managed.provider,
        provider_id=managed.provider_id,
        client_id=managed.client_id,
        secret=managed.secret,
        settings=managed.settings,
    )
    with pytest.raises(ValidationError, match='does not match'):
        save_settings(rf, {'openid_connect_login': 'disabled'})
    with pytest.raises(ValidationError, match='does not match'):
        save_settings(rf, credentials('https://second.example'))
    other.refresh_from_db()
    assert SocialAccount.objects.filter(pk=link.pk).exists()


@pytest.mark.django_db
def test_invalid_saved_oidc_id_does_not_delete_github_links(rf):
    configure_oidc(rf)
    user = User.objects.create_user('github@example.org', 'test')
    link = SocialAccount.objects.create(user=user, provider='github', uid='github-user')
    providers = saved_providers()
    providers['openid_connect']['provider_id'] = 'github'
    GlobalSettingsObject().settings.set('login_providers', providers)
    with pytest.raises(ValidationError, match='invalid'):
        save_settings(rf, credentials('https://second.example'), configuration_revision(providers))
    assert SocialAccount.objects.filter(pk=link.pk).exists()


@pytest.mark.django_db
def test_unowned_generic_id_is_not_adopted(rf):
    other = SocialApp.objects.create(
        provider='openid_connect',
        provider_id='openid_connect',
        client_id='other',
        secret='other',
        settings={'server_url': 'https://other.example'},
    )
    save_settings(rf, {'openid_connect_login': 'enabled'})
    with pytest.raises(ValidationError, match='does not match'):
        save_settings(rf, credentials('https://id.example/realm'))
    other.refresh_from_db()
    assert other.secret == 'other'
    assert not saved_providers()['openid_connect']['issuer']


def oidc_authorization(client, issuer, app, **params):
    responses.get(
        issuer.rstrip('/') + '/.well-known/openid-configuration',
        json={
            'issuer': issuer,
            'authorization_endpoint': 'https://id.example/authorize',
            'token_endpoint': 'https://id.example/token',
            'userinfo_endpoint': 'https://id.example/userinfo',
            'jwks_uri': 'https://id.example/jwks',
        },
    )
    start = client.get(reverse('openid_connect_login', args=[app.provider_id]), params)
    assert start.status_code == 302
    params = parse_qs(urlparse(start.url).query)
    return reverse('openid_connect_callback', args=[app.provider_id]), params['state'][0]


@pytest.mark.django_db
@responses.activate
def test_reauthentication_does_not_suspend_an_oidc_account_write(client, rf, settings):
    settings.SOCIALACCOUNT_REAUTHENTICATION_REQUIRED = True
    app = configure_oidc(rf)
    user = User.objects.create_user('connect@example.org', 'test')
    client.force_login(user)
    callback, state = oidc_authorization(client, app.settings['server_url'], app, process='connect')
    responses.post('https://id.example/token', json={'access_token': 'token'})
    responses.get('https://id.example/userinfo', json={'sub': 'connect'})
    assert client.get(callback, {'code': 'code', 'state': state}).url == reverse('account_reauthenticate')
    assert 'account_reauthentication_state' not in client.session
    assert not SocialAccount.objects.filter(user=user).exists()


@pytest.mark.django_db
@responses.activate
def test_slash_issuer_and_id_token(client, rf):
    issuer = 'https://id.example/realm/'
    app = configure_oidc(rf, issuer)
    assert app.settings['server_url'] == issuer
    user = User.objects.create_user('oidc@example.org', 'test')
    EmailAddress.objects.create(user=user, email=user.email, primary=True, verified=True)
    callback, state = oidc_authorization(client, issuer, app)
    token = jwt.encode(
        {
            'iss': issuer,
            'aud': 'client',
            'sub': 'user',
            'exp': int(import_time.time()) + 300,
            'email': user.email,
            'email_verified': True,
        },
        'test-signing-secret-at-least-32-bytes',
        algorithm='HS256',
    )
    responses.post('https://id.example/token', json={'access_token': 'token', 'id_token': token})
    responses.get(
        'https://id.example/userinfo',
        json={
            'sub': 'user',
            'email': user.email,
            'email_verified': True,
        },
    )
    client.get(callback, {'code': 'code', 'state': state})
    assert int(client.session['_auth_user_id']) == user.pk
    user.refresh_from_db()
    assert user.has_usable_password()


@transactional_oidc
@pytest.mark.parametrize('change', ['issuer', 'client', 'secret', 'restore', 'reenable'])
@responses.activate
def test_callback_rejected_if_configuration_changes_during_userinfo(client, rf, change):
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    user = User.objects.create_user('race@example.org', 'test')
    unrelated = SocialAccount.objects.create(user=user, provider='github', uid='old')
    EmailAddress.objects.create(user=user, email=user.email, primary=True, verified=True)
    callback, state = oidc_authorization(client, issuer, app)
    responses.post('https://id.example/token', json={'access_token': 'token'})

    def replace_configuration():
        close_old_connections()
        try:
            change_oidc_configuration(rf, issuer, change)
        finally:
            connections.close_all()

    def change_issuer(request):
        # The administrative transaction commits on a different DB connection
        # while this callback is still fetching data, before it takes the lock.
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(replace_configuration).result(timeout=10)
        return (
            200,
            {'Content-Type': 'application/json'},
            '{"sub":"old","email":"race@example.org","email_verified":true}',
        )

    responses.add_callback(responses.GET, 'https://id.example/userinfo', callback=change_issuer)
    response = client.get(callback, {'code': 'code', 'state': state})
    assert response.url == reverse('auth.login')
    assert list(SocialAccount.objects.filter(user=user)) == [unrelated]


@transactional_oidc
@responses.activate
def test_independent_callbacks_complete_concurrently_and_block_admin_cutover(client, rf):
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    other_client = Client()
    users = [User.objects.create_user(f'concurrent-{i}@example.org', 'test') for i in range(2)]
    unrelated = SocialAccount.objects.create(user=users[0], provider='github', uid='first')
    for user in users:
        EmailAddress.objects.create(user=user, email=user.email, primary=True, verified=True)

    callback, first_state = oidc_authorization(client, issuer, app)
    _, second_state = oidc_authorization(other_client, issuer, app)
    responses.post('https://id.example/token', json={'access_token': 'first'})
    responses.post('https://id.example/token', json={'access_token': 'second'})
    for subject, user in zip(('first', 'second'), users, strict=True):
        responses.get(
            'https://id.example/userinfo',
            json={
                'sub': subject,
                'email': user.email,
                'email_verified': True,
            },
        )

    first_ready, release_first = Event(), Event()

    def pause_first(sender, request, sociallogin, **kwargs):
        if sociallogin.account.uid == 'first':
            first_ready.set()
            assert release_first.wait(timeout=10)

    def finish_first():
        try:
            return client.get(callback, {'code': 'code', 'state': first_state})
        finally:
            connections.close_all()

    pre_social_login.connect(pause_first)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(finish_first)
            try:
                assert first_ready.wait(timeout=10)
                with pytest.raises(OperationalError) as blocked, transaction.atomic():
                    GlobalSettingsObject_SettingsStore.objects.select_for_update(nowait=True).get(key='login_providers')
                assert blocked.value.__cause__.sqlstate == '55P03'
                other_client.get(callback, {'code': 'code', 'state': second_state})
                assert int(other_client.session['_auth_user_id']) == users[1].pk
                assert SocialAccount.objects.filter(provider=app.provider_id, user=users[1]).exists()
                assert not first.done()
            finally:
                release_first.set()
            first.result(timeout=10)
    finally:
        pre_social_login.disconnect(pause_first)

    assert int(client.session['_auth_user_id']) == users[0].pk
    save_settings(rf, credentials('https://replacement.example'))
    assert set(SocialAccount.objects.filter(provider=app.provider_id).values_list('user_id', flat=True)) == {
        user.pk for user in users
    }
    assert SocialAccount.objects.filter(pk=unrelated.pk).exists()


@transactional_oidc
@responses.activate
def test_simultaneous_pending_signups_create_one_account(client, rf, settings):
    settings.EVENTYAY_REGISTRATION = True
    app = configure_oidc(rf)
    issuer = app.settings['server_url']
    clients = [client, Client()]
    responses.post('https://id.example/token', json={'access_token': 'token'})
    responses.get('https://id.example/userinfo', json={'sub': 'same-subject'})
    signup = reverse('socialaccount_signup')
    for browser in clients:
        callback, state = oidc_authorization(browser, issuer, app)
        assert browser.get(callback, {'code': 'code', 'state': state}).url == signup
    start = Barrier(2)

    def submit(browser, email):
        try:
            start.wait(timeout=10)
            return browser.post(signup, {'email': email}).url
        finally:
            connections.close_all()

    emails = ['one@example.org', 'two@example.org']
    with ThreadPoolExecutor(max_workers=2) as pool:
        redirects = [pool.submit(submit, browser, email) for browser, email in zip(clients, emails, strict=True)]
        assert [future.result(timeout=10) for future in redirects].count(reverse('auth.login')) == 1

    account = SocialAccount.objects.get(provider=app.provider_id, uid='same-subject')
    assert list(User.objects.filter(email__in=emails).values_list('pk', flat=True)) == [account.user_id]


@transactional_oidc
@pytest.mark.parametrize('subjects', [('same', 'same'), ('first', 'second')])
@responses.activate
def test_simultaneous_oidc_auto_signups_create_one_user(client, rf, settings, subjects):
    settings.EVENTYAY_REGISTRATION = True
    app = configure_oidc(rf)
    email = 'oidc-signup@example.org'
    browsers = [client, Client()]
    states = [oidc_authorization(browser, app.settings['server_url'], app) for browser in browsers]
    for subject in subjects:
        responses.post('https://id.example/token', json={'access_token': subject})
    userinfo_ready = Barrier(2)

    def userinfo(request):
        subject = request.headers['Authorization'].removeprefix('Bearer ')
        userinfo_ready.wait(timeout=10)
        claims = {'sub': subject, 'email': email, 'email_verified': True}
        return 200, {'Content-Type': 'application/json'}, json.dumps(claims)

    responses.add_callback(responses.GET, 'https://id.example/userinfo', callback=userinfo)

    def finish(browser, callback, state):
        try:
            browser.get(callback, {'code': 'code', 'state': state})
            return int(browser.session['_auth_user_id'])
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [
            pool.submit(finish, browser, callback, state)
            for browser, (callback, state) in zip(browsers, states, strict=True)
        ]
        auth_users = [future.result(timeout=10) for future in results]

    user = User.objects.get(email=email)
    assert auth_users == [user.pk, user.pk]
    assert set(SocialAccount.objects.filter(user=user, provider=app.provider_id).values_list('uid', flat=True)) == set(
        subjects
    )


@pytest.mark.django_db
@responses.activate
def test_discovery_rejects_wrong_issuer_and_insecure_endpoints(client, rf):
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    url = reverse('openid_connect_login', args=[app.provider_id])
    discovery = issuer + '/.well-known/openid-configuration'
    metadata = {
        'issuer': 'https://wrong.example',
        'authorization_endpoint': 'https://id.example/authorize',
        'token_endpoint': 'https://id.example/token',
        'userinfo_endpoint': 'https://id.example/userinfo',
    }
    responses.get(discovery, json=metadata)
    assert client.get(url).url == reverse('auth.login')
    responses.replace(responses.GET, discovery, json=[])
    assert client.get(url).url == reverse('auth.login')
    responses.replace(
        responses.GET, discovery, json={**metadata, 'issuer': issuer, 'token_endpoint_auth_methods_supported': None}
    )
    assert client.get(url).url == reverse('auth.login')
    responses.replace(
        responses.GET,
        discovery,
        json={
            **metadata,
            'issuer': issuer,
            'token_endpoint': 'http://id.example/token',
        },
    )
    assert client.get(url).url == reverse('auth.login')
    responses.replace(
        responses.GET, discovery, json={**metadata, 'issuer': issuer, 'token_endpoint': 'https://keycloak/token'}
    )
    assert urlparse(client.get(url).url).netloc == 'id.example'
    assert not SocialAccount.objects.exists()


@pytest.mark.django_db
@responses.activate
def test_oidc_rejects_cross_origin_redirect_with_token_post_body(client, rf):
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    callback, state = oidc_authorization(client, issuer, app)
    token = responses.post('https://id.example/token', status=307, headers={'Location': 'https://other.example/token'})
    redirected = responses.post('https://other.example/token', json={'access_token': 'token'})
    assert client.get(callback, {'code': 'code', 'state': state}).url == reverse('auth.login')
    assert token.call_count == 1
    assert redirected.call_count == 0


@pytest.mark.django_db
@responses.activate
def test_verified_external_email_uses_allauth_password_safeguard(client, rf):
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    user = User.objects.create_user('unverified@example.org', 'test')
    EmailAddress.objects.filter(user=user).delete()
    assert user.has_usable_password()
    callback, state = oidc_authorization(client, issuer, app)
    responses.post('https://id.example/token', json={'access_token': 'token'})
    responses.get(
        'https://id.example/userinfo',
        json={
            'sub': 'user',
            'email': user.email,
            'email_verified': True,
        },
    )
    client.get(callback, {'code': 'code', 'state': state})
    user.refresh_from_db()
    assert not user.has_usable_password()
    assert SocialAccount.objects.filter(user=user, provider=app.provider_id).exists()


@pytest.mark.django_db
def test_invalid_json_does_not_break_native_login(client):
    GlobalSettingsObject_SettingsStore.objects.update_or_create(
        key='login_providers',
        defaults={'value': '{invalid'},
    )
    GlobalSettingsObject().settings.flush()
    response = client.get(reverse('auth.login'))
    assert response.status_code == 200
    assert BeautifulSoup(response.content, 'html.parser').select_one('form input[type=password]')


@pytest.mark.django_db
@responses.activate
def test_userinfo_subject_must_match_id_token(client, rf):
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    user = User.objects.create_user('subject@example.org', 'test')
    EmailAddress.objects.create(user=user, email=user.email, primary=True, verified=True)
    callback, state = oidc_authorization(client, issuer, app)
    token = jwt.encode(
        {
            'iss': issuer,
            'aud': 'client',
            'sub': 'id-token-subject',
            'exp': int(import_time.time()) + 300,
            'email': user.email,
            'email_verified': True,
        },
        'test-signing-secret-at-least-32-bytes',
        algorithm='HS256',
    )
    responses.post('https://id.example/token', json={'access_token': 'token', 'id_token': token})
    responses.get(
        'https://id.example/userinfo',
        json={
            'sub': 'different-subject',
            'email': user.email,
            'email_verified': True,
        },
    )
    client.get(callback, {'code': 'code', 'state': state})
    assert '_auth_user_id' not in client.session
    assert not SocialAccount.objects.filter(user=user).exists()
