Configuration
=============

Eventyay uses an INI configuration file. The complete list of currently
documented settings is maintained in the shared
:doc:`configuration reference </reference/configuration>`.

Platform operators should also review the existing payment, email, telemetry,
and plugin documentation before enabling those services.

OpenID Connect sign-in
----------------------

Eventyay supports one administrator-managed OpenID Connect (OIDC)
registration through django-allauth. Eventyay's lockfile pins django-allauth
65.23.0, the version tested for this integration.

Setup
~~~~~

Register a confidential client using the authorization code flow with the
``openid``, ``profile``, and ``email`` scopes. Eventyay sends PKCE (S256). In
the platform administrator's social login settings, enable OpenID Connect,
then save the exact issuer URL, client ID, client secret, and an optional
button label. Register the redirect URI that Eventyay then displays. The
redirect URI is derived from the issuer and client ID, so it changes whenever
either of them changes.

The saved secret is never shown again. Leaving the secret field blank keeps it
only while the issuer and client ID are unchanged; a new issuer or client ID
requires its own secret, otherwise the change is not saved.

Provider requirements
~~~~~~~~~~~~~~~~~~~~~

* The issuer must be an HTTPS URL without query, fragment, or credentials, and
  must exactly match the ``issuer`` the provider publishes, including any
  trailing slash.
* The discovery document, token, UserInfo, and key endpoints must respond
  directly over HTTPS. Redirects are refused, including ones that only add a
  trailing slash. The authorization and logout endpoints must also be HTTPS.
* Private providers are supported. Eventyay applies no host or network
  restrictions to the configured issuer. TLS certificates are verified with
  the CA bundle used by Python ``requests``; for a private CA, set
  ``REQUESTS_CA_BUNDLE`` for the Eventyay processes. That bundle replaces the
  default one for all outbound requests, so it must also contain the public
  roots used by other services.
* Advertise the token endpoint authentication methods explicitly. Allauth
  prefers ``client_secret_post`` when it is advertised and uses
  ``client_secret_basic`` when Basic is advertised without Post. When metadata
  omits the methods, Allauth sends credentials in the POST body, even though
  OIDC Discovery specifies Basic as the default.
* Publish a working ``userinfo_endpoint`` that returns JSON with the same
  subject as the ID token. Although Discovery only recommends this endpoint,
  this Allauth configuration requests it even when an ID token is available.
* Publish an authorization endpoint URL without a query string. Allauth
  appends a new query string and does not correctly merge existing parameters.

Trust model
~~~~~~~~~~~

Platform administrators are trusted to configure only identity providers they
trust. The configured provider is trusted to make accurate identity and
email-verification assertions; Eventyay adds no verification of its own.

Eventyay enables Allauth email authentication and automatic linking. An email
address the provider reports as verified (``email_verified``) signs in to the
existing Eventyay account with that address and links it, including staff and
administrator accounts. If the matching local email is unverified and the user
has a usable password, Allauth invalidates that password before inserting the
social account link. If the link insert fails, for example after a concurrent
link wins, the password change can persist even though the sign-in fails.
Allauth also treats an email without an ``EmailAddress`` record as
unverified. This applies to accounts created before Allauth was integrated
unless the ``backfill_emailaddress`` management command has created their
records. Such an account is linked and any usable password is invalidated,
but the sign-in then waits for email verification.

Security guarantees
~~~~~~~~~~~~~~~~~~~

* **Registration isolation.** Account links are namespaced by the exact issuer
  and client ID. A sign-in only matches links made under the registration that
  handled it, and only if the ID token's ``iss`` equals that registration's
  issuer and the UserInfo ``sub`` equals the ID token's ``sub``. Links made
  under a previous registration are kept and become usable again if that exact
  registration is restored.
* **Active registration.** A sign-in is accepted only if its registration is
  the one currently configured and enabled. This is checked before Allauth
  looks up or updates a stored account, again before it links or logs in an
  account, and before a pending signup creates one. Callbacks addressed to a
  replaced registration's redirect URI are not routed.
* **Transport.** Every back-channel request is made over HTTPS without
  following redirects. The discovery document must be a JSON object whose
  ``issuer`` exactly equals the configured issuer, and the endpoint URLs above
  must be HTTPS; otherwise the sign-in stops before any credential, code, or
  token is sent to an endpoint from that document. ID tokens received directly
  from the token endpoint are not signature-checked, as OIDC Core 1.0 allows,
  because TLS protects that exchange.
* **Settings.** The login provider settings and the managed Allauth
  ``SocialApp`` are saved in one database transaction.

Limitations
~~~~~~~~~~~

* There is one managed registration. Eventyay reserves ``SocialApp`` provider
  IDs of the form ``oidc-`` followed by 32 hexadecimal characters. Other
  ``openid_connect`` apps are never changed or deleted, but cannot be used to
  sign in through Eventyay. If more than one managed app exists, the settings
  page refuses OIDC changes, and a sign-in that matches more than one app fails
  with a server error, until an operator removes the duplicates.
* The active-registration checks are not synchronised with settings changes.
  A sign-in that passed its last check completes even if the registration
  changes before it finishes, and a check may see the previous registration
  until the administrator's change is committed.
* Changing or disabling the registration does not end existing Eventyay
  sessions. After the client ID changes or OIDC is disabled, completing a
  pending signup started earlier fails with a server error and creates no
  account; Allauth behaves the same for other providers.
* Changing the issuer or client ID leaves existing links unused. Users are
  linked again by verified email, or sign up again.

.. toctree::
   :maxdepth: 1

   turnstile
   ../admin/telemetry
