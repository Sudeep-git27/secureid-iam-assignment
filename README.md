# SecureID — IAM Authentication & Registration Assignment

This project follows the supplied Implementation Guidelines and reference SecureID screens.

## Stack

- HTML
- CSS
- JavaScript
- Node.js + Express
- bcryptjs for password hashing
- server-generated, hashed OTP challenges
- HttpOnly SameSite session cookie
- JWT protected API
- otplib + QRCode for authenticator MFA setup

## Registration journey

Registration → Email OTP → SMS OTP → MFA setup → Authenticator setup → MFA verification → Registration Success → Login.

## Login journey

Login → invalid credentials state → MFA challenge → Email OTP → wrong/expired states → authenticated dashboard.

## Required API endpoints

- POST /api/register
- POST /api/send-email-otp
- POST /api/verify-email-otp
- POST /api/send-sms-otp
- POST /api/verify-sms-otp
- POST /api/login
- POST /api/verify-login-otp
- GET /api/me
- POST /api/logout
- POST /api/token
- GET /api/protected

## OTP demo

Email/SMS delivery is simulated as required by the guidelines. The server console prints the generated OTP. The OTP is never generated in the browser, returned in the API response, or stored as plaintext.

## Run locally

```bash
npm install
npm start
```

Open:

http://localhost:3000

## Vercel

This repository contains `vercel.json` and `api/index.js` for Vercel deployment.

For a real production deployment, set a strong `JWT_SECRET` environment variable in Vercel. This demo uses in-memory user/challenge/session storage so it can be run without an external database; restarting the server clears demo accounts and sessions.

## Important demo note

The assignment asks for simulated email/SMS delivery. To test an OTP, submit the form and read the OTP printed in the Node/Vercel server logs. Do not expose the OTP in the browser response.
