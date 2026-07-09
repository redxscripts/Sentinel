import { EmbedBuilder, PermissionFlagsBits } from "discord.js";
import { MODULE_MAP } from "../utils/modules.js";

const ADMIN_PERMISSIONS = [
  PermissionFlagsBits.Administrator,
  PermissionFlagsBits.ManageGuild,
  PermissionFlagsBits.ManageRoles,
  PermissionFlagsBits.ManageChannels,
  PermissionFlagsBits.ManageWebhooks,
  PermissionFlagsBits.BanMembers,
  PermissionFlagsBits.KickMembers
];

export class Antinuke {
  constructor(client) {
    this.client = client;
    this.db = client.db;
    this.config = client.config.antinuke;
    this.tracker = new Map();
    this.cooldown = new Map();
  }

  isBotOwner(userId) {
    return this.client.config.owners?.includes(userId);
  }

  isModuleEnabled(guildId, moduleId) {
    const g = this.db.getGuild(guildId);
    if (g.enabled === false) return false;
    if (g.enabled === null && this.config.defaultEnabled === false) return false;
    if (g.modules[moduleId] === false) return false;
    if (g.modules[moduleId] === undefined && this.config.defaultEnabled === false) return false;
    return true;
  }

  getPunishment(guildId) {
    const g = this.db.getGuild(guildId);
    return g.punishment || this.config.defaultPunishment || "ban";
  }

  getThreshold(guildId, moduleId) {
    const g = this.db.getGuild(guildId);
    return g.threshold?.[moduleId] ?? this.config.defaultThreshold ?? 3;
  }

  getTimeframe(guildId, moduleId) {
    const g = this.db.getGuild(guildId);
    return g.timeframe?.[moduleId] ?? this.config.defaultTimeframe ?? 10000;
  }

  isWhitelisted(guildId, member) {
    if (!member) return false;
    const g = this.db.getGuild(guildId);
    if (g.whitelist.users.includes(member.id)) return true;
    return member.roles.cache.some((r) => g.whitelist.roles.includes(r.id));
  }

  isImmune(guildId, member) {
    if (!member) return false;
    if (this.isBotOwner(member.id)) return true;
    if (member.id === member.guild.ownerId) return true;
    if (this.isWhitelisted(guildId, member)) return true;
    const bot = member.guild.members.me;
    if (bot && member.roles.highest.position >= bot.roles.highest.position && !member.guild.ownerId) {
      // still allow checking; owner handled above
    }
    return false;
  }

  hasDangerousPermission(permissions) {
    if (!permissions) return false;
    return ADMIN_PERMISSIONS.some((p) => permissions.has(p));
  }

  registerHit(guildId, moduleId, executorId) {
    const key = `${guildId}:${moduleId}:${executorId}`;
    const tf = this.getTimeframe(guildId, moduleId);
    const now = Date.now();
    const hits = (this.tracker.get(key) || []).filter((t) => now - t < tf);
    hits.push(now);
    this.tracker.set(key, hits);
    const threshold = this.getThreshold(guildId, moduleId);
    return hits.length > threshold;
  }

  clearHits(guildId, moduleId, executorId) {
    this.tracker.delete(`${guildId}:${moduleId}:${executorId}`);
  }

  inCooldown(key) {
    const until = this.cooldown.get(key);
    return until && Date.now() < until;
  }

  setCooldown(key, ms = 5000) {
    this.cooldown.set(key, Date.now() + ms);
  }

  async punish(guild, executor, moduleId, reason) {
    if (!executor || executor.id === guild.ownerId) return;
    if (this.isBotOwner(executor.id)) return;

    const key = `punish:${guild.id}:${executor.id}`;
    if (this.inCooldown(key)) return;
    this.setCooldown(key, 8000);

    const punishment = this.getPunishment(guild.id);
    let action = "none";
    try {
      if (punishment === "ban") {
        await guild.members.ban(executor.id, { reason: `Sentinel Antinuke [${moduleId}]: ${reason}` });
        action = "Banned";
      } else if (punishment === "kick") {
        await executor.kick(`Sentinel Antinuke [${moduleId}]: ${reason}`);
        action = "Kicked";
      } else if (punishment === "demote") {
        const bot = guild.members.me;
        const removable = executor.roles.cache.filter(
          (r) => r.id !== guild.id && (!bot || r.position < bot.roles.highest.position)
        );
        await executor.roles.remove(removable, `Sentinel Antinuke [${moduleId}]: ${reason}`);
        action = "Demoted";
      } else if (punishment === "timeout") {
        const ms = 1000 * 60 * 60;
        await executor.timeout(ms, `Sentinel Antinuke [${moduleId}]: ${reason}`);
        action = "Timed out";
      }
    } catch (err) {
      action = `Failed (${err.message})`;
    }

    await this.log(guild, {
      moduleId,
      executor,
      reason,
      action,
      punishment
    });
    return action;
  }

  async log(guild, info) {
    const g = this.db.getGuild(guild.id);
    const channelId = g.logs?.channel;
    if (!channelId) return;
    const channel = guild.channels.cache.get(channelId);
    if (!channel) return;

    const embed = new EmbedBuilder()
      .setTitle(`Antinuke Triggered: ${MODULE_MAP[info.moduleId]?.label || info.moduleId}`)
      .setColor(0xff0000)
      .setTimestamp()
      .addFields(
        { name: "Executor", value: `${info.executor.tag} (${info.executor.id})`, inline: true },
        { name: "Action", value: info.action, inline: true },
        { name: "Module", value: info.moduleId, inline: true },
        { name: "Reason", value: info.reason || "Threshold exceeded" }
      );
    try {
      await channel.send({ embeds: [embed] });
    } catch {
      // ignore missing perms
    }
  }
}
