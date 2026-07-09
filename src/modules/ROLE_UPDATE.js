import { PermissionsBitField } from "discord.js";

const DANGEROUS = [
  "Administrator",
  "ManageGuild",
  "ManageRoles",
  "ManageChannels",
  "ManageWebhooks",
  "BanMembers",
  "KickMembers",
  "ManageEvents"
];

export default async function ({ entry }) {
  const changes = entry.changes || [];
  const permChange = changes.find((c) => c.key === "permissions");
  if (!permChange) return "Member mass-edited roles";
  const after = permChange.new ?? permChange.value ?? null;
  if (!after) return "Member mass-edited roles";
  try {
    const perms = new PermissionsBitField(BigInt(after));
    if (DANGEROUS.some((p) => perms.has(PermissionsBitField.Flags[p]))) {
      return "Member granted dangerous permissions to a role";
    }
  } catch {
    return "Member mass-edited roles";
  }
  return null;
}
