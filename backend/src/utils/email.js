// src/utils/email.js — AuraSign with Brevo SMTP
const nodemailer = require('nodemailer');
const logger = require('./logger');

let transporter;

function getTransporter() {
  if (!transporter) {
    transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST || 'smtp-relay.brevo.com',
      port: parseInt(process.env.SMTP_PORT) || 587,
      secure: process.env.SMTP_SECURE === 'true',
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
    });
  }
  return transporter;
}

const baseTemplate = (content) => `
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: #0a0a12; color: #e2e8f0; }
    .wrap { max-width: 560px; margin: 40px auto; padding: 20px; }
    .card { background: linear-gradient(135deg, #13131f 0%, #1a1a2e 100%); border-radius: 16px; padding: 40px; border: 1px solid rgba(139, 92, 246, 0.2); box-shadow: 0 0 40px rgba(139, 92, 246, 0.1); }
    .logo { display: flex; align-items: center; gap: 10px; margin-bottom: 32px; }
    .logo-icon { width: 36px; height: 36px; background: linear-gradient(135deg, #8b5cf6, #6366f1); border-radius: 10px; display: flex; align-items: center; justify-content: center; font-size: 18px; line-height: 36px; text-align: center; }
    .logo-text { font-size: 1.4rem; font-weight: 800; background: linear-gradient(90deg, #a78bfa, #818cf8); -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text; }
    h2 { color: #f1f5f9; font-size: 1.3rem; margin-bottom: 14px; font-weight: 700; }
    p { color: #94a3b8; line-height: 1.7; margin-bottom: 16px; font-size: 0.95rem; }
    .btn { display: inline-block; background: linear-gradient(135deg, #8b5cf6, #6366f1); color: #fff !important; text-decoration: none; padding: 13px 28px; border-radius: 10px; font-weight: 600; font-size: 0.95rem; margin: 8px 0 16px; letter-spacing: 0.01em; }
    .note { background: rgba(139, 92, 246, 0.08); border: 1px solid rgba(139, 92, 246, 0.15); border-radius: 10px; padding: 14px 18px; font-size: 0.83rem; color: #64748b; margin-top: 20px; }
    hr { border: none; border-top: 1px solid rgba(255,255,255,0.07); margin: 24px 0; }
    .footer { text-align: center; color: #475569; font-size: 0.78rem; margin-top: 28px; line-height: 1.6; }
    .footer a { color: #6366f1; text-decoration: none; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="logo">
        <div class="logo-icon">✦</div>
        <div class="logo-text">AuraSign</div>
      </div>
      ${content}
    </div>
    <div class="footer">
      © ${new Date().getFullYear()} AuraSign · <a href="https://aurasign.xyz">aurasign.xyz</a><br>
      You received this because an account was created or a request was made with this email.
    </div>
  </div>
</body>
</html>
`;

async function sendEmail({ to, subject, html }) {
  try {
    if (!process.env.SMTP_USER || !process.env.SMTP_PASS) {
      logger.warn(`[EMAIL SKIP] To: ${to} | Subject: ${subject} | (SMTP not configured)`);
      return;
    }
    await getTransporter().sendMail({
      from: process.env.EMAIL_FROM || 'AuraSign <noreply@aurasign.xyz>',
      to, subject, html,
    });
    logger.info(`Email sent to ${to}: ${subject}`);
  } catch (err) {
    logger.error(`Failed to send email to ${to}:`, err);
  }
}

async function sendVerificationEmail(email, token, baseUrl) {
  const link = `${baseUrl}/api/v1/platform/auth/verify-email?token=${token}`;
  await sendEmail({
    to: email,
    subject: 'Verify your AuraSign email',
    html: baseTemplate(`
      <h2>Verify your email address</h2>
      <p>Click the button below to verify your email and activate your AuraSign account.</p>
      <a href="${link}" class="btn">Verify Email →</a>
      <div class="note">Link expires in 24 hours. If you didn't create an account, you can safely ignore this email.</div>
    `),
  });
}

async function sendAppUserVerificationEmail(email, token, baseUrl, appName, appSlug) {
  const link = `${baseUrl}/api/v1/auth/verify-email?token=${token}`;
  await sendEmail({
    to: email,
    subject: `Verify your email for ${appName}`,
    html: baseTemplate(`
      <h2>Verify your ${appName} account</h2>
      <p>You've created an account on <strong>${appName}</strong>. Click below to verify your email address.</p>
      <a href="${link}" class="btn">Verify Email →</a>
      <div class="note">Powered by AuraSign · ${appName} uses AuraSign for secure authentication. Link expires in 24 hours.</div>
    `),
  });
}

async function sendPasswordResetEmail(email, token, baseUrl, forApp) {
  const link = forApp
    ? `${baseUrl}/auth/${forApp}/reset-password?token=${token}`
    : `${baseUrl}/reset-password?token=${token}`;
  await sendEmail({
    to: email,
    subject: 'Reset your AuraSign password',
    html: baseTemplate(`
      <h2>Reset your password</h2>
      <p>We received a request to reset your password. Click below to choose a new one.</p>
      <a href="${link}" class="btn">Reset Password →</a>
      <div class="note">This link expires in 1 hour. If you didn't request this, you can safely ignore this email.</div>
    `),
  });
}

async function sendAppPasswordResetEmail(email, token, baseUrl, appName, appSlug) {
  const link = `${baseUrl}/auth/${appSlug}/reset-password?token=${token}`;
  await sendEmail({
    to: email,
    subject: `Reset your ${appName} password`,
    html: baseTemplate(`
      <h2>Reset your ${appName} password</h2>
      <p>We received a request to reset the password for your <strong>${appName}</strong> account.</p>
      <a href="${link}" class="btn">Reset Password →</a>
      <div class="note">This link expires in 1 hour. Powered by AuraSign secure authentication.</div>
    `),
  });
}

async function sendWelcomeEmail(email, firstName) {
  await sendEmail({
    to: email,
    subject: 'Welcome to AuraSign',
    html: baseTemplate(`
      <h2>Welcome, ${firstName}! ✦</h2>
      <p>Your AuraSign developer account is ready. You can now register apps, issue API keys, manage users, and control authentication — all from one dashboard.</p>
      <a href="${process.env.BASE_URL || 'https://aurasign.xyz'}" class="btn">Open Dashboard →</a>
    `),
  });
}

async function sendAdminInviteEmail(email, appName, inviterName, token, baseUrl) {
  const link = `${baseUrl}/accept-invite?token=${token}`;
  await sendEmail({
    to: email,
    subject: `You've been invited to admin ${appName} on AuraSign`,
    html: baseTemplate(`
      <h2>Admin Invitation</h2>
      <p><strong>${inviterName}</strong> has invited you to manage <strong>${appName}</strong> on AuraSign.</p>
      <a href="${link}" class="btn">Accept Invitation →</a>
      <div class="note">This invite expires in 48 hours.</div>
    `),
  });
}

module.exports = {
  sendEmail,
  sendVerificationEmail,
  sendAppUserVerificationEmail,
  sendPasswordResetEmail,
  sendAppPasswordResetEmail,
  sendWelcomeEmail,
  sendAdminInviteEmail,
};
