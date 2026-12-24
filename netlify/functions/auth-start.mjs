
import crypto from 'node:crypto';
import { APP_ID, SESSION_SECRET, sign, redirect, json } from './_auth.mjs';

export async function handler(event) {
  if (event.httpMethod !== 'GET') {
    return json(405, { error: 'Method not allowed' });
  }

  if (!APP_ID || !SESSION_SECRET) {
    return json(500, { error: 'Configuration Facebook manquante' });
  }

  const state = crypto.randomBytes(24).toString('hex');
  const signature = sign(state);

  const redirectUri = `${process.env.URL || 'https://' + event.headers.host}/.netlify/functions/auth-callback`;

  const params = new URLSearchParams({
    client_id: APP_ID,
    redirect_uri: redirectUri,
    state,
    scope: 'public_profile',
    response_type: 'code'
  });

  return redirect(
    `https://www.facebook.com/v22.0/dialog/oauth?${params}`,
    {
      'set-cookie': `sg_oauth_state=${state}.${signature}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`
    }
  );
}
