// Password helpers. PHP used password_hash()/password_verify() with PASSWORD_DEFAULT
// (bcrypt, cost 10), so bcryptjs keeps the existing sample hashes verifiable.
import bcrypt from "bcryptjs";

export function hashPassword(plain) {
  return bcrypt.hash(plain, 10);
}

export function verifyPassword(plain, hash) {
  if (!plain || !hash) return Promise.resolve(false);
  try {
    return bcrypt.compare(plain, hash);
  } catch {
    return Promise.resolve(false);
  }
}

// Original rules: 8+ characters, at least 1 uppercase letter and 1 number.
export function isStrongPassword(value) {
  return /^(?=.*[A-Z])(?=.*\d).{8,}$/.test(value);
}

export function isValidEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}
