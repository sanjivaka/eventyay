:orphan:

Social Login Setup
--------------------------

To enable social login for providers, you first need to create an OAuth application on the provider's website.


I. Google OAuth Application
----------------------------
Create an OAuth application on https://console.developers.google.com/

Instructions:

- Follow the setup guide: https://medium.com/@tony.infisical/guide-to-using-oauth-2-0-to-access-google-apis-dead94d6866d

- Set the callback URL to: `{domain}/accounts/google/login/callback/`

- Add the client ID and client secret to admin settings


II. Github OAuth Application
-----------------------------
Create an OAuth application on https://github.com/settings/applications/new

Instructions:

- Set the callback URL to: `{domain}/accounts/github/login/callback/`

- Add the client ID and client secret to admin settings


III. MediaWiki OAuth Application
---------------------------------
To enable MediaWiki social login for your eventyay instance, you need to register an OAuth application with MediaWiki.

Important Notes
~~~~~~~~~~~~~~~~

- The OAuth application must be approved by a MediaWiki administrator

- Until approved, only the application owner can log in

Registration Steps
~~~~~~~~~~~~~~~~~~~

1. Register your OAuth application at: 
   https://meta.wikimedia.org/wiki/Special:OAuthConsumerRegistration/propose

2. Callback URL Configuration

   - Set the OAuth "callback" URL to: `{domain}/accounts/mediawiki/login/callback/`

   - Example: `http://localhost:8000/accounts/mediawiki/login/callback/`
   
3. Carefully read and follow the instructions on the registration page. Tick option: access private information.

4. The registered application will return:

   - One consumer key

   - One consumer secret

5. Add the consumer key and consumer secret to your eventyay admin settings

After Approval
~~~~~~~~~~~~~~~
Once approved, other users can log in to your eventyay instance using their MediaWiki account.


IV. Generic OpenID Connect (OIDC)
---------------------------------

Eventyay supports OIDC-compatible identity providers (such as Keycloak) through
Django Allauth's generic OpenID Connect provider.

1. Register an OIDC client with the identity provider. The default callback for
   a new configuration is
   ``https://your-eventyay-domain/accounts/oidc/openid_connect/login/callback/``.
   For a previously configured installation, use the callback URL shown in
   Social login settings. It includes the saved provider ID.
2. In Eventyay's admin **Social login settings**, enable **OpenID Connect**.
3. Enter the issuer URL (for example, ``https://id.example.org/realms/example``),
   client ID and secret, and save. Optionally customize the login button label
   or make OIDC the preferred login method.

Disabling the provider removes its Allauth configuration and blocks new OIDC
logins. Native password login and other configured providers remain available.

Changing the issuer or client ID assigns a new callback URL. Register the URL
shown in Social login settings with the identity provider. Eventyay retains the
previous links as inactive account records and removes locally stored tokens
for those links from the managed application. The inactive records retain
profile claims as part of the user's account data. Re-entering the old issuer
or client ID assigns a fresh callback URL and leaves the old links inactive.
Changing only the secret or label preserves the active links. Credential
changes and disabling OIDC expire pending OIDC logins and signups.

An identity provider must send a matching email and a verified-email claim
for Eventyay to reconnect an existing account automatically. Users at identity
providers without that claim can still use their existing Eventyay sign-in
method. A signup form cannot register an email already in use. If Allauth asks
you to confirm your identity when connecting an OIDC account, restart the
connection after confirming.

OIDC configuration is an instance-administrator trust decision. Only configure an
identity provider you trust to authenticate Eventyay users. Discovery and token
requests originate from the Eventyay server; private HTTPS identity providers
are supported. Operators who restrict outbound access should enforce this in
network or proxy policy. The issuer identifier is stored exactly as entered
(apart from surrounding whitespace).

Existing native password login remains available, but Allauth may invalidate a
local password when connecting a verified external email to an account without a
verified local email address. This prevents pre-hijacked accounts. Existing
sessions survive issuer changes.

If Social login settings reports malformed saved data, an instance operator
can repair the affected fields in the global ``login_providers`` settings
record after backing it up securely. Preserve credentials, unknown provider
entries, and the managed OIDC app and provider IDs while repairing the record.
