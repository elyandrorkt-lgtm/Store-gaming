import {
  APP_ID,
  APP_SECRET,
  ADMIN_ID,
  cookieValue,
  sign,
  makeSession,
  json,
  redirect
} from './_auth.mjs';

export async function handler(event) {
  if (event.httpMethod !== 'GET') {
    return json(405, { error: 'Method not allowed' });
  }

  const params = event.queryStringParameters || {};
  const { code, state, error } = params;

  if (error || !code || !state) {
    return json(400, { error: 'Connexion Facebook annulée ou invalide' });
  }

  if (!APP_ID || !APP_SECRET || !ADMIN_ID) {
    return json(500, { error: 'Configuration Facebook manquante' });
  }

  const savedState = cookieValue(event, 'sg_oauth_state');
  const [savedValue, savedSignature] = savedState.split('.');

  if (
    !savedValue ||
    !savedSignature ||
    savedValue !== state ||
    sign(savedValue) !== savedSignature
  ) {
    return json(403, { error: 'Vérification de sécurité échouée' });
  }

  const redirectUri =
    `${process.env.URL || 'https://' + event.headers.host}/.netlify/functions/auth-callback`;

  try {
    const tokenParams = new URLSearchParams({
      client_id: APP_ID,
      client_secret: APP_SECRET,
      redirect_uri: redirectUri,
      code
    });

    const tokenResponse = await fetch(
      `https://graph.facebook.com/v22.0/oauth/access_token?${tokenParams}`
    );

    const tokenData = await tokenResponse.json();

    if (!tokenResponse.ok || !tokenData.access_token) {
      return json(401, { error: 'Échec de la connexion Facebook' });
    }

    const profileParams = new URLSearchParams({
      fields: 'id,name',
      access_token: tokenData.access_token
    });

    const profileResponse = await fetch(
      `https://graph.facebook.com/v22.0/me?${profileParams}`
    );

    const user = await profileResponse.json();

    if (!profileResponse.ok || !user.id) {
      return json(401, { error: 'Impossible de vérifier le compte Facebook' });
    }

    if (String(user.id) !== String(ADMIN_ID)) {
      return json(403, { error: 'Compte Facebook non autorisé' });
    }

    const session = makeSession(user);

    return redirect('/', {
      'set-cookie': `sg_session=${encodeURIComponent(session)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
    });

  } catch {
    return json(500, { error: 'Erreur pendant la connexion Facebook' });
  }
}