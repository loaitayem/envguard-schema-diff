'use strict';

/**
 * Sample inputs. Every credential below is fake and is assembled from pieces at load time,
 * so no complete token-shaped string sits in the repository source.
 */

const FAKE_STRIPE = ['sk', 'live', '51Hxxxxxxxxxxxxxxxxxxxx9f2a'].join('_');
const FAKE_AWS = 'AKIA' + 'FAKEFAKEFAKE' + 'DEMO';

const EXAMPLE = [
  '# Required configuration for the API service',
  'NODE_ENV=production',
  'PORT=3000',
  'DATABASE_URL=postgresql://user:password@localhost:5432/dbname',
  'REDIS_URL=redis://localhost:6379/0',
  'JWT_SECRET=REPLACE_ME',
  'STRIPE_SECRET_KEY=REPLACE_ME',
  'SENTRY_DSN=https://example.com/1',
  'LOG_LEVEL=info',
  'SMTP_PASSWORD=REPLACE_ME',
  'FEATURE_NEW_CHECKOUT=false',
  '',
].join('\n');

const CLEAN_EXAMPLE = [
  '# Non-secret configuration. Secrets are injected by the platform at runtime and are not kept in .env.',
  'NODE_ENV=production',
  'PORT=3000',
  'DATABASE_URL=postgresql://user:password@localhost:5432/dbname',
  'REDIS_URL=redis://localhost:6379/0',
  'SENTRY_DSN=https://example.com/1',
  'LOG_LEVEL=info',
  'FEATURE_NEW_CHECKOUT=false',
  '',
].join('\n');

const PRESETS = [
  {
    id: 'drifted',
    label: 'Drifted Production .env',
    envName: '.env.production',
    env: [
      'NODE_ENV=production',
      'PORT=eighty',
      'DATABASE_URL=postgresql://app:Zq8vLm3Kp0Rt@db.internal.example:5432/app',
      'REDIS_URL=redis://cache.internal.example:6379/0',
      'JWT_SECRET=changeme',
      `STRIPE_SECRET_KEY=${FAKE_STRIPE}`,
      'LOG_LEVEL=info',
      'LOG_LEVEL=debug',
      'SMTP_PASSWORD=',
      'FEATURE_NEW_CHECKOUT=false',
      `LEGACY_ADMIN_TOKEN=${FAKE_AWS} # envguard-ignore: EG-SEC-001`,
      '',
    ].join('\n'),
    example: EXAMPLE,
  },
  {
    id: 'clean',
    label: 'Clean Synchronized .env',
    envName: '.env',
    env: [
      'NODE_ENV=production',
      'PORT=8080',
      'DATABASE_URL=postgresql://user:password@localhost:5432/dbname',
      'REDIS_URL=redis://localhost:6379/0',
      'SENTRY_DSN=https://example.com/1',
      'LOG_LEVEL=warn',
      'FEATURE_NEW_CHECKOUT=true',
      '',
    ].join('\n'),
    example: CLEAN_EXAMPLE,
  },
  {
    id: 'syntax',
    label: 'Syntax & Quote Errors',
    envName: '.env',
    env: [
      'NODE_ENV=production',
      'PORT 3000',
      '1BAD-KEY=value',
      'APP_TITLE=My Great App',
      'QUOTED="done" trailing',
      'LOG_LEVEL=info',
      'GREETING="hello world',
      '',
    ].join('\n'),
    example: ['NODE_ENV=production', 'PORT=3000', 'LOG_LEVEL=info', 'GREETING=hello', ''].join('\n'),
  },
];

module.exports = { PRESETS };
