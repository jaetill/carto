export const DEBUG_MODE = true;

// Local-backend mode: `npm run dev:local` sets VITE_LOCAL_API (see .env.localapi),
// which points the API at the local server and disables the Cognito gates.
export const LOCAL_API = import.meta.env.VITE_LOCAL_API || '';

export const API_BASE =
  LOCAL_API || 'https://9o7c3668a4.execute-api.us-east-2.amazonaws.com/prod';

const PROD_ORIGIN = 'https://carto.jaetill.com';
const DEV_ORIGIN = 'http://localhost:5173';

const origin = import.meta.env.DEV ? DEV_ORIGIN : PROD_ORIGIN;

export const COGNITO = {
  region: 'us-east-2',
  userPoolId: 'us-east-2_xneeJzaDJ',
  domain: 'just.jaetill.com',
  clientId: '3r633l045s8fse9v1ebubk8re6',
  redirectUri: `${origin}/callback.html`,
  logoutUri: `${origin}/`,
  scopes: ['openid', 'email', 'profile', 'aws.cognito.signin.user.admin'],
};
