/**
 * Fake credentials for scanner tests. They are assembled at runtime so no token-shaped literal sits in the
 * repository (keeps GitHub push protection and secret scanners quiet). None of them is a real credential.
 */
const j = (...parts: string[]) => parts.join('');

export const b64url = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

/** A structurally valid JWT with the given role claim; the signature is filler. */
export function fakeJwt(role: string | undefined, ref = 'abcdefghijklmnopqrst'): string {
  const payload: Record<string, unknown> = {
    iss: 'supabase',
    ref,
    iat: 1700000000,
    exp: 2000000000,
  };
  if (role !== undefined) payload.role = role;
  return `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(payload)}.${'s'.repeat(43)}`;
}

export const FAKE = {
  awsAccessKey: 'AKIAIOSFODNN7EXAMPLE', // AWS' documented example key
  awsSecret: j('wJalrXUtnFEMI/K7MDENG', '/bPxRfiCYEXAMPLEKEY'), // AWS' documented example secret (40 chars)
  stripeLive: j('sk', '_live_', 'Ab3dE5gH7jK9mN1pQ3sT5vXy'),
  stripeRestricted: j('rk', '_live_', 'Ab3dE5gH7jK9mN1pQ3sT5vXy'),
  stripePublishable: j('pk', '_live_', 'Ab3dE5gH7jK9mN1pQ3sT5vXy'),
  stripePublishableTest: j('pk', '_test_', 'Ab3dE5gH7jK9mN1pQ3sT5vXy'),
  stripeTest: j('sk', '_test_', 'Ab3dE5gH7jK9mN1pQ3sT5vXy'),
  openaiLegacy: j('sk', '-', 'A1b2C3d4E5f6G7h8I9j0K1l2'),
  openaiProject: j('sk', '-proj-', 'A1b2C3d4E5-f6G7h8I9_j0K1l2M3'),
  openaiServiceAccount: j('sk', '-svcacct-', 'A1b2C3d4E5-f6G7h8I9_j0K1l2M3'),
  openaiAdmin: j('sk', '-admin-', 'A1b2C3d4E5-f6G7h8I9_j0K1l2M3'),
  anthropic: j('sk', '-ant-api03-', 'A1b2C3d4E5f6G7h8I9j0K1l2'),
  githubClassic: j('gh', 'p_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'),
  githubFineGrained: j('github', '_pat_', 'A1b2C3d4E5f6G7h8I9j0K1', '_L2m3N4o5P6q7R8s9T0u1V2w3'),
  githubOauth: j('gh', 'o_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'),
  githubUser: j('gh', 'u_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'),
  githubServer: j('gh', 's_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'),
  githubRefresh: j('gh', 'r_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'),
  supabaseSecret: j('sb', '_secret_', 'A1b2C3d4E5f6G7h8I9j0'),
  slackBot: j('xo', 'xb-', '1234567890-', '1234567890123-', 'A1b2C3d4E5f6G7h8I9j0K1l2'),
  supabasePublishable: j('sb', '_publishable_', 'A1b2C3d4E5f6G7h8I9j0'),
  firebaseWebKey: j('AIza', 'SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6'),
  geminiApiKey: j('AIza', 'SyZ9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J'),
  genericKey: 'Zx9Qw8Er7Ty6Ui5Op4As3Df2',
  dbPassword: 'Tr0ub4dor&3-horse-staple',
  bearer: j('abcdef', '0123456789', 'ABCDEFghijkl'),
};

export const PEM_HEADER = j('-----BEGIN ', 'PRIVATE KEY-----');
