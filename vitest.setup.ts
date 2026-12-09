// Settings every route test needs; individual tests override them with vi.stubEnv.
process.env.QUOTA_HMAC_KEY ??= 'test-only-hmac-key-0123456789abcdef0123456789abcdef0123';
process.env.MAINTENANCE_TOKEN ??= 'test-only-maintenance-token-0123456789abcdef0123456789';
