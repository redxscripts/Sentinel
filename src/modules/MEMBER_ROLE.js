import { PermissionsBitField } from "discord.js";

const DANGEROUS = [
  "Administrator",
  "ManageGuild",
  "ManageRoles",
  "ManageChannels",
  "ManageWebhooks",
  "BanMembers",
  "KickMembers"
];

export default async function ({ guild, entry }) {
  const changes = entry.changes || [];
  const roleChange = changes.find((c) => c.key === "roles");
  if (!roleChange) return null;

  const before = roleChange.old ?? roleChange.old_value ?? [];
  const after = roleChange.new ?? roleChange.new_value ?? [];
  const beforeSet = new Set(Array.isArray(before) ? before : []);
  const added = (Array.isArray(after) ? after : []).filter((id) => !beforeSet.has(id));

  for (const roleId of added) {
    const role = guild.roles.cache.get(roleId);
    if (!role) continue;
    if (DANGEROUS.some((p) => role.permissions.has(PermissionsBitField.Flags[p]))) {
      return `Member granted dangerous role "${role.name}" to a user`;
    }
  }
  if (added.length > 0) return "Member assigned roles to a user";
  return null;
}
