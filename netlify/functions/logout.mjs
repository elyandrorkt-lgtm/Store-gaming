import { json } from './_auth.mjs';

export async function handler(event) {
  if (event.httpMethod !== 'POST') {
    return json(405, { error: 'Method not allowed' });
  }

  return json(200, { success: true }, {
    'set-cookie': 'sg_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0'
  });
}