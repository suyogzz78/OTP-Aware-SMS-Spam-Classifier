import bcrypt from "bcryptjs";

const teamMembers = new Map();

export async function initializeUsers() {
 

  if (teamMembers.size === 0) {
    const nestyadminpass = await bcrypt.hash("Nestyadmin@4545", 10);
    const nestydevpass = await bcrypt.hash("Nestydev@4545", 10);

    teamMembers.set("NestSms", {
      id: "1",
      username: "NestSms",
      password: nestydevpass,
      role: "developer",
    });
  }
}

export async function verifyCredentials(username, password) {
  const user = teamMembers.get(username);
  console.log(`[AUTH] User found:`, user ? "YES" : "NO");

  if (!user) return null;

  const isValid = await bcrypt.compare(password, user.password);
  console.log(`[AUTH] Password valid: ${isValid}`);

  if (!isValid) return null;

  return {
    id: user.id,
    username: user.username,
    role: user.role,
  };
}
