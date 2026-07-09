import { AuditLogEvent } from "discord.js";

export const MODULES = [
  {
    id: "BAN",
    label: "Anti Mass Ban",
    description: "Punishes members who ban an unusual number of users.",
    actions: [AuditLogEvent.MemberBanAdd]
  },
  {
    id: "UNBAN",
    label: "Anti Mass Unban",
    description: "Punishes members who unban an unusual number of users.",
    actions: [AuditLogEvent.MemberBanRemove]
  },
  {
    id: "KICK",
    label: "Anti Mass Kick",
    description: "Punishes members who kick an unusual number of users.",
    actions: [AuditLogEvent.MemberKick]
  },
  {
    id: "CHANNEL_CREATE",
    label: "Anti Channel Create",
    description: "Punishes members who mass-create channels.",
    actions: [AuditLogEvent.ChannelCreate]
  },
  {
    id: "CHANNEL_DELETE",
    label: "Anti Channel Delete",
    description: "Punishes members who mass-delete channels.",
    actions: [AuditLogEvent.ChannelDelete]
  },
  {
    id: "CHANNEL_UPDATE",
    label: "Anti Channel Update",
    description: "Punishes members who mass-edit channels or change permissions.",
    actions: [AuditLogEvent.ChannelUpdate]
  },
  {
    id: "ROLE_CREATE",
    label: "Anti Role Create",
    description: "Punishes members who mass-create roles.",
    actions: [AuditLogEvent.RoleCreate]
  },
  {
    id: "ROLE_DELETE",
    label: "Anti Role Delete",
    description: "Punishes members who mass-delete roles.",
    actions: [AuditLogEvent.RoleDelete]
  },
  {
    id: "ROLE_UPDATE",
    label: "Anti Role Update",
    description: "Punishes members who mass-edit roles or grant dangerous permissions.",
    actions: [AuditLogEvent.RoleUpdate]
  },
  {
    id: "GUILD_UPDATE",
    label: "Anti Server Edit",
    description: "Punishes members who rename/reshape the server, change icon or region.",
    actions: [AuditLogEvent.GuildUpdate]
  },
  {
    id: "WEBHOOK_CREATE",
    label: "Anti Webhook Create",
    description: "Punishes members who create webhooks.",
    actions: [AuditLogEvent.WebhookCreate]
  },
  {
    id: "BOT_ADD",
    label: "Anti Bot Add",
    description: "Punishes members who invite untrusted bots.",
    actions: [AuditLogEvent.BotAdd]
  },
  {
    id: "EMOJI_CREATE",
    label: "Anti Emoji Create",
    description: "Punishes members who mass-create emojis/stickers.",
    actions: [AuditLogEvent.EmojiCreate, AuditLogEvent.StickerCreate]
  },
  {
    id: "EMOJI_DELETE",
    label: "Anti Emoji Delete",
    description: "Punishes members who mass-delete emojis/stickers.",
    actions: [AuditLogEvent.EmojiDelete, AuditLogEvent.StickerDelete]
  },
  {
    id: "MEMBER_ROLE",
    label: "Anti Admin Grant",
    description: "Punishes members who grant administrative roles or dangerous permissions to others.",
    actions: [AuditLogEvent.MemberRoleUpdate]
  },
  {
    id: "INTEGRATION_CREATE",
    label: "Anti Integration",
    description: "Punishes members who add malicious integrations / apps.",
    actions: [AuditLogEvent.IntegrationCreate]
  }
];

export const MODULE_MAP = Object.fromEntries(MODULES.map((m) => [m.id, m]));
export const ACTION_TO_MODULE = (() => {
  const map = new Map();
  for (const m of MODULES) for (const a of m.actions) map.set(a, m.id);
  return map;
})();

export const PUNISHMENTS = ["ban", "kick", "demote", "timeout", "none"];
