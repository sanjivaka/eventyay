import time as import_time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
import responses
from allauth.account.models import EmailAddress
from allauth.socialaccount.adapter import get_adapter
from allauth.socialaccount.models import SocialAccount, SocialApp, SocialLogin
from bs4 import BeautifulSoup
from django.apps import apps
from django.contrib.messages.storage.fallback import FallbackStorage
from django.core.exceptions import ValidationError
from django.db import OperationalError, close_old_connections, connection, connections, transaction
from django.template.loader import render_to_string
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils.timezone import now
from django_scopes import scopes_disabled
from redis import Redis

from eventyay.base.models import User
from eventyay.base.models import cache as model_cache
from eventyay.base.settings import GlobalSettingsObject, GlobalSettingsObject_SettingsStore
from eventyay.eventyay_common.views.account.basic import get_social_account_provider_label
from eventyay.plugins.socialauth.views import SocialLoginView, configuration_revision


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
        revision = configuration_revision(saved_providers())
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
    assert not SocialLoginView().gs.settings.get('login_providers', as_type=dict)['github']['client_id']


@pytest.mark.django_db
def test_oidc_credential_rotation_and_stale_forms(rf):
    first, second = 'https://first.example', 'https://second.example'
    app = configure_oidc(rf, first)
    alice = User.objects.create_user('alice@example.org', 'test')
    link = SocialAccount.objects.create(user=alice, provider=app.provider_id, uid='alice')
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
    save_settings(rf, credentials(second))
    app.refresh_from_db()
    assert app.provider_id != 'openid_connect'
    assert not SocialAccount.objects.filter(pk=link.pk).exists()
    with pytest.raises(ValidationError, match='Reload'):
        save_settings(rf, credentials(first), before_switch)
    assert SocialApp.objects.get(pk=app.pk).settings['server_url'] == second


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
        responses.get(issuer + '/userinfo', json={'email': alice.email, 'email_verified': True, 'sub': realm})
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
        assert list(links.values_list('uid', flat=True)) == [realm]

        assert get_social_account_provider_label(alice) == ('APC Login' if realm == 'second' else 'OpenID Connect')

    assert SocialAccount.objects.filter(pk=github.pk).exists()
    client.force_login(admin)
    session = client.session
    session['eventyay_auth_login_time'] = import_time.time()
    session.save()
    admin.staffsession_set.create(date_start=now(), session_key=session.session_key)
    detail = reverse('eventyay_admin:admin.users.edit', kwargs={'id': alice.pk})
    for status in ('Active', 'Inactive provider'):
        page = BeautifulSoup(client.get(detail).content, 'html.parser')
        row = page.find('td', string='APC Login').parent
        assert row.select_one('.label').get_text(strip=True) == status
        if status == 'Active':
            submit_form(client, url, {'openid_connect_login': 'disabled'})
    assert not SocialApp.objects.filter(provider='openid_connect').exists()
    submit_form(client, url, {'openid_connect_login': 'enabled'})
    assert SocialApp.objects.get(provider='openid_connect').settings['server_url'] == issuer


@pytest.mark.django_db
def test_malformed_oidc_settings_leave_login_and_admin_available(client, preferred_login_providers):
    gs = GlobalSettingsObject()
    providers = gs.settings.get('login_providers', as_type=dict)
    gs.settings.set('login_providers', {**providers, 'openid_connect': 'disabled', 'google': 'disabled'})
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
    url = reverse('plugins:socialauth:admin.global.social.auth.settings')
    response = submit_form(client, url, {'preferred_provider': 'none', 'save_credentials': 'credentials'})
    assert response.status_code == 302
    assert saved_providers()['github']['client_id'] == providers['github']['client_id']
    assert not saved_providers()['github']['is_preferred']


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
@pytest.mark.parametrize('change', ['client', 'secret', 'restore', 'reenable'])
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
    GlobalSettingsObject().settings.set(
        'login_providers',
        {
            'openid_connect': {
                'state': True,
                'client_id': 'client',
                'secret': 'secret',
                'display_name': 'Company login',
                'is_preferred': preferred,
            }
        },
    )
    html = render_to_string('pretixpresale/fragment_modals.html', request=rf.get('/'))
    assert 'Login with Company login' in html


@pytest.mark.django_db
def test_oidc_normalization_locks_before_updating():
    GlobalSettingsObject().settings.set('login_providers', {'openid_connect': {'display_name': 'Latest'}})
    with CaptureQueriesContext(connection) as queries:
        view = SocialLoginView()
    statements = [query['sql'] for query in queries]
    lock = next(i for i, sql in enumerate(statements) if 'FOR UPDATE' in sql)
    write = next(i for i, sql in enumerate(statements) if sql.startswith('UPDATE'))
    assert lock < write
    assert view.gs.settings.get('login_providers', as_type=dict)['openid_connect']['display_name'] == 'Latest'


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


def oidc_authorization(client, issuer, app):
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
    start = client.get(reverse('openid_connect_login', args=[app.provider_id]))
    assert start.status_code == 302
    params = parse_qs(urlparse(start.url).query)
    return reverse('openid_connect_callback', args=[app.provider_id]), params['state'][0]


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
@responses.activate
def test_callback_rejected_if_issuer_changes_during_userinfo(client, rf):
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    user = User.objects.create_user('race@example.org', 'test')
    unrelated = SocialAccount.objects.create(user=user, provider='github', uid='old')
    EmailAddress.objects.create(user=user, email=user.email, primary=True, verified=True)
    callback, state = oidc_authorization(client, issuer, app)
    responses.post('https://id.example/token', json={'access_token': 'token'})

    def replace_issuer():
        close_old_connections()
        try:
            save_settings(rf, credentials('https://replacement.example'))
        finally:
            connections.close_all()

    def change_issuer(request):
        # The administrative transaction commits on a different DB connection
        # while this callback is still fetching data, before it takes the lock.
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(replace_issuer).result(timeout=10)
        return (
            200,
            {'Content-Type': 'application/json'},
            '{"sub":"old","email":"race@example.org","email_verified":true}',
        )

    responses.add_callback(responses.GET, 'https://id.example/userinfo', callback=change_issuer)
    response = client.get(callback, {'code': 'code', 'state': state})
    assert response.status_code == 404
    assert saved_providers()['openid_connect']['issuer'] == 'https://replacement.example'
    assert list(SocialAccount.objects.filter(user=user)) == [unrelated]


@transactional_oidc
@responses.activate
def test_callback_holds_settings_lock_before_lookup_and_save(client, rf, monkeypatch):
    if not connection.features.has_select_for_update_nowait:
        pytest.skip('Requires database row locking with NOWAIT')
    issuer = 'https://id.example/realm'
    app = configure_oidc(rf, issuer)
    user = User.objects.create_user('lock@example.org', 'test')
    unrelated = SocialAccount.objects.create(user=user, provider='github', uid='user')
    EmailAddress.objects.create(user=user, email=user.email, primary=True, verified=True)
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

    def probe_lock():
        close_old_connections()
        try:
            with transaction.atomic():
                GlobalSettingsObject_SettingsStore.objects.select_for_update(nowait=True).get(key='login_providers')
        except OperationalError as exc:
            assert (getattr(exc.__cause__, 'sqlstate', None) or getattr(exc.__cause__, 'pgcode', None)) == '55P03'
            return True
        finally:
            connections.close_all()
        return False

    seen = []
    original_lookup, original_save = SocialLogin.lookup, SocialLogin.save

    def lookup(login):
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert pool.submit(probe_lock).result(timeout=10)
        seen.append('lookup')
        return original_lookup(login)

    def save(login, request, **kwargs):
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert pool.submit(probe_lock).result(timeout=10)
        seen.append('save')
        return original_save(login, request, **kwargs)

    monkeypatch.setattr(SocialLogin, 'lookup', lookup)
    monkeypatch.setattr(SocialLogin, 'save', save)
    client.get(callback, {'code': 'code', 'state': state})
    assert seen == ['lookup', 'save']
    assert SocialAccount.objects.filter(user=user, provider=app.provider_id).exists()
    save_settings(rf, credentials('https://replacement.example'))
    assert list(SocialAccount.objects.filter(user=user)) == [unrelated]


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
