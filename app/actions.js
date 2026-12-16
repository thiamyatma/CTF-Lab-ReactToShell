export async function login(formData) {
  const email = formData.get('email');
  const password = formData.get('password');
  return { ok: false, email, password };
}
