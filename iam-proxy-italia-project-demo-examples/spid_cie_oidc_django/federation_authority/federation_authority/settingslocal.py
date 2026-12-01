import aiohttp
import os

import sys
import logging

from spid_cie_oidc import __version__
from urllib.parse import urlparse


if len(sys.argv) > 1 and sys.argv[1] == 'test':
    logging.disable(logging.CRITICAL)

# Build paths inside the project like this: os.path.join(BASE_DIR, ...)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# SECURITY WARNING: keep the secret key used in production secret!
# CHANGE THIS VALUE
SECRET_KEY = 'lrx(fg&+2e=$l=y8$!£$%$/£%412345234534543--345234-dfdfgsdf-myg%r3z!yjm(lg*l%-z'

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = True

# the path corresponding the admin backend, default if not defined: admin/
# CHANGE THIS VALUE
ADMIN_PATH = 'admin/'
APPEND_SLASH = False

# required for onboarding checks and also for all the leafs
# URLs from env; defaults for local dev (127.0.0.1)
OIDCFED_DEFAULT_TRUST_ANCHOR = os.environ.get(
    "TRUST_ANCHOR_URL", "http://127.0.0.1:5002"
)
OIDCFED_TRUST_ANCHORS = [OIDCFED_DEFAULT_TRUST_ANCHOR]

TRUST_ANCHOR_URL = os.environ.get("TRUST_ANCHOR_URL", "http://127.0.0.1:5002")

OIDCFED_REQUIRED_TRUST_MARKS = []

# Trust mark profiles for entity types the TA onboards (config only, TA does not act as RP/OP)
OIDCFED_FEDERATION_TRUST_MARKS_PROFILES = {
    "openid_relying_party__public": {},
    "openid_relying_party__private": {},
}

HTTPC_PARAMS = {
    "connection": {"ssl": False},
    "session": {"timeout": aiohttp.ClientTimeout(total=4)},
}

# TA is admin-only; no RP/OP user-facing pages
LOGIN_REDIRECT_URL = "/admin/"
LOGOUT_REDIRECT_URL = "/admin/"
LOGIN_URL = "/admin/login/"


FEDERATION_DEFAULT_POLICY = {
    "openid_relying_party": {
      # TODO: to be customized for each entities, not somethinf to default!
      # "client_id": {"value":  "https://rp.example.it/spid"},
      # "redirect_uris": {
        # "subset_of": [
          # "https://rp.example.it/spid/cb1",
          # "https://rp.example.it/spid/cb2"
        # ]
      # },
      # "organization_name": {"value": "Example RP organization name"},
      # "logo_uri": {
         # "one_of": [
            # "https://rp.example.it/logo_small.jpg",
            # "https://rp.example.it/logo_big.jpg"
         # ],
         # "default": "https://rp.example.it/logo_small.jpg"
      # },
       # "policy_uri": {
         # "value": "https://rp.example.it/policy.html"
       # },
       # "tos_uri": {
         # "value": "https://rp.example.it/tos.html"
      # },
      "grant_types": {
        "subset_of": [
          "authorization_code",
          "refresh_token"
         ]
      },
    # TODO: to be customized for each actor
    "constraints": {
      # "naming_constraints": {
        # "permitted": [
          # "https://rp.example.it"
      # ]
    # },

    # defines how many intermediaries are allowed to this trust anchor
    "max_path_length": 1
  },
  },
  # TODO: TBD
  "openid_provider": {},
  "federation_entity": {},
  "oauth_resource": {},
  "wallet_provider": {},
  "openid_credential_verifier": {}
}

ALLOWED_HOSTS = ['*']
AUTH_USER_MODEL = 'spid_cie_oidc_accounts.User'

INSTALLED_APPS = [
    'spid_cie_oidc.accounts',
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    # 'prettyjson',
    "bootstrap_italia_template",
    'spid_cie_oidc.entity',
    'spid_cie_oidc.authority',
    'spid_cie_oidc.onboarding',
    'djagger'
]

TEMPLATE_LOADERS = (
  'django.template.loaders.eggs.Loader'
)

DJAGGER_DOCUMENT = {
    "info": dict(
        title = "OIDC Federation Trust Anchor API",
        description = "OpenAPI 3.0 - Trust Anchor federation endpoints (fetch, resolve, list, trust_mark_status)",
        termsOfService = "",
        contact = {
            "email": "contatti@developers.italia.it",
            "url": "https://github.com/italia/spid-cie-oidc-django",
            "name" : "Developers Italia"
        },
        license = {
            "name": "CC BY 4.0",
            "url": "https://creativecommons.org/licenses/by/4.0/"
        },
        version = __version__,
        x_logo = {
            "name": "Developers italia",
            "url": "https://developers.italia.it/assets/icons/logo-it.svg"
        }
    ),
    "url_names": [
        # Federation Authority
        'oidcfed_fetch',
        'oidcfed_resolve',
        'oidcfed_list',
        'oidcfed_trust_mark_status',
        'oidcfed_advanced_entity_listing',
    ]
}

DATABASES = {
    # if you need more power
    # 'default': {
    # 'ENGINE': 'django.db.backends.mysql',
    # 'NAME': 'that-username',
    # 'HOST': 'localhost',
    # 'USER': 'that-user',
    # 'PASSWORD': 'that-password',
    # 'PORT': '',
    # 'OPTIONS': {'init_command': "SET sql_mode='STRICT_TRANS_TABLES'"}
    # },
    'default': {
       'ENGINE': 'django.db.backends.sqlite3',
       'NAME': os.path.join(BASE_DIR, 'db.sqlite3'),
    }
}

# https://docs.djangoproject.com/en/2.0/topics/i18n/

LANGUAGE_CODE = 'it-it'
TIME_ZONE = 'Europe/Rome'
USE_I18N = True
USE_L10N = True
USE_TZ = True

DATA_UPLOAD_MAX_NUMBER_FIELDS = 65000

# email notification on errors
# DEFAULT_FROM_EMAIL = 'fedauth-noreply@DOMAIN'
# SERVER_EMAIL = DEFAULT_FROM_EMAIL
# EMAIL_HOST = 'smtpservice.yourdomain.it'
# EMAIL_HOST_USER = 'myemail@hotmail.com'
# EMAIL_HOST_PASSWORD = 'mypassword'
# EMAIL_PORT = 587
# EMAIL_USE_TLS = True

ADMINS = [('name surname', 'user1@DOMAIN'),
          ('name surnale', 'user2@DOMAIN'),]

# LOGGING
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'default': {
            # exact format is not important, this is the minimum information
            'format': '%(asctime)s %(name)-12s %(levelname)-8s %(message)s',
        },
        'detailed': {
            'format': '%(asctime)s %(name)-12s %(levelname)-8s %(message)s [%(pathname)s %(funcName)s:%(lineno)s]'
        },
    },
    'filters': {
        'require_debug_false': {
            '()': 'django.utils.log.RequireDebugFalse'
        }
    },
    'handlers': {
        'mail_admins': {
            'formatter': 'detailed',
            'level': 'ERROR',
            'filters': ['require_debug_false'],
            'class': 'django.utils.log.AdminEmailHandler'
        },
        'console': {
            'formatter': 'default',
            'level': 'DEBUG',
            'class': 'logging.StreamHandler',
        },
        "daily": {
          "class": "logging.handlers.TimedRotatingFileHandler",
          "level": "INFO",
          "formatter": "default",
          "filename": f"{BASE_DIR}/logs/trust_anchor.log",
          "when": "midnight",
          "backupCount": 96
        }
    },
    'loggers': {
        'django': {
            'handlers': ['console', 'mail_admins'],
            'level': 'ERROR',
            'propagate': False,
        },
        'spid_cie_oidc': {
            'handlers': ['console', 'mail_admins', "daily"],
            'level': 'INFO',
            'propagate': False,
        }
    }
}

#wallet trust anchor settings
PRIVATE_KEY_TYPE = "EC"

# X.509 parade
X509_COUNTRY_NAME = "IT"
X509_STATE_OR_PROVINCE_NAME = "Lazio"
X509_LOCALITY_NAME = "Rome"
X509_ORGANIZATION_NAME = "Example Wallet Trust Anchor"
X509_COMMON_NAME = urlparse(OIDCFED_DEFAULT_TRUST_ANCHOR).hostname
X509_CRL_URL = f"{OIDCFED_DEFAULT_TRUST_ANCHOR.rstrip('/')}/x509/crl.pem"
X509_EXPORT_DIR = "/certs/x509"

ENTITY_TYPE_LEAFS = [
    "openid_relying_party",
    "openid_provider",
    "openid_credential_issuer",
    "oauth_resource",
    "wallet_solution",
    "openid_wallet_provider",
    "openid_credential_verifier"
]