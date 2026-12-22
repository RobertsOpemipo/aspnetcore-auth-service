// k6 run load/auth.js     (stack running: docker compose up -d --build)
//
// Two workloads, run together:
//   login    – password sign-ins. Deliberately expensive: 600,000 PBKDF2 iterations each.
//   sessions – refresh (rotate the refresh token) and call /me with the new access token,
//              which is what clients do all day long. Cheap by design.
import http from 'k6/http';
import { check } from 'k6';
import exec from 'k6/execution';

const API = __ENV.API || 'http://localhost:8080';
const PASSWORD = 'plum-orbit-candle-42';
const USERS = 60;
const json = { headers: { 'Content-Type': 'application/json' } };

export const options = {
  scenarios: {
    login:    { executor: 'constant-vus', vus: 8,  duration: '20s', exec: 'login' },
    sessions: { executor: 'constant-vus', vus: 32, duration: '20s', exec: 'sessions' },
  },
  // Thresholds double as a per-scenario breakdown in the summary.
  thresholds: {
    'http_req_failed': ['rate==0'],
    'http_req_duration{scenario:sessions}': ['p(95)<100'],
    'http_req_duration{scenario:login}': ['p(95)<10000'],   // queued behind the hashing limit, by design
    'http_reqs{scenario:sessions}': ['count>0'],
    'http_reqs{scenario:login}': ['count>0'],
  },
};

export function setup() {
  const run = Date.now();
  const emails = [];
  for (let i = 0; i < USERS; i++) {
    const email = `load-${run}-${i}@example.com`;
    const r = http.post(`${API}/auth/register`, JSON.stringify({ email, password: PASSWORD }), json);
    check(r, { registered: (x) => x.status === 201 });
    emails.push(email);
  }
  return { emails };
}

// One user per VU, so parallel sign-ins never trip one account's lockout.
const userFor = (data) => data.emails[(exec.vu.idInTest - 1) % data.emails.length];

export function login(data) {
  const r = http.post(`${API}/auth/login`, JSON.stringify({ email: userFor(data), password: PASSWORD }), json);
  check(r, { 'login 200': (x) => x.status === 200 });
}

let refreshToken = null;

export function sessions(data) {
  if (refreshToken === null) {
    const r = http.post(`${API}/auth/login`, JSON.stringify({ email: userFor(data), password: PASSWORD }), json);
    refreshToken = r.json('refresh_token');
  }
  const r = http.post(`${API}/auth/refresh`, JSON.stringify({ refresh_token: refreshToken }), json);
  if (!check(r, { 'refresh 200': (x) => x.status === 200 })) { refreshToken = null; return; }
  refreshToken = r.json('refresh_token');
  const me = http.get(`${API}/me`, { headers: { Authorization: `Bearer ${r.json('access_token')}` } });
  check(me, { 'me 200': (x) => x.status === 200 });
}
