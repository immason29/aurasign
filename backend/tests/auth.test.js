// tests/auth.test.js
const request = require('supertest');
process.env.NODE_ENV = 'test';
process.env.DB_PATH = ':memory:';
process.env.JWT_SECRET = 'test_jwt_secret_32chars_minimum_here';
process.env.JWT_REFRESH_SECRET = 'test_refresh_secret_32chars_here_!!';
process.env.BCRYPT_ROUNDS = '4'; // fast for tests

const app = require('../src/index');
const db = require('../src/config/database');

beforeAll(async () => {
  await db.initSchema();
});

describe('Health check', () => {
  it('GET /health → 200', async () => {
    const res = await request(app).get('/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
  });
});

describe('Platform Auth — Register', () => {
  it('registers a new user', async () => {
    const res = await request(app)
      .post('/api/v1/platform/auth/register')
      .send({
        email: 'test@example.com',
        password: 'Password123',
        first_name: 'Test',
        last_name: 'User',
      });
    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
    expect(res.body.data.user.email).toBe('test@example.com');
  });

  it('rejects duplicate email', async () => {
    const res = await request(app)
      .post('/api/v1/platform/auth/register')
      .send({ email: 'test@example.com', password: 'Password123', first_name: 'A', last_name: 'B' });
    expect(res.status).toBe(409);
  });

  it('rejects weak password', async () => {
    const res = await request(app)
      .post('/api/v1/platform/auth/register')
      .send({ email: 'new@example.com', password: 'weak', first_name: 'A', last_name: 'B' });
    expect(res.status).toBe(422);
  });
});

describe('Platform Auth — Login', () => {
  it('rejects invalid credentials', async () => {
    const res = await request(app)
      .post('/api/v1/platform/auth/login')
      .send({ email: 'test@example.com', password: 'WrongPassword1' });
    expect(res.status).toBe(401);
  });
});

describe('API endpoints exist', () => {
  it('GET /api/v1 → service info', async () => {
    const res = await request(app).get('/api/v1');
    expect(res.status).toBe(200);
    expect(res.body.service).toContain('Vaultex');
  });
});
