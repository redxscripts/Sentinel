export default {
  name: "config",
  aliases: ["settings"],
  adminOnly: true,
  async execute(client, message) {
    const an = client.antinuke;
    const guildId = message.guild.id;
    const g = an.db.getGuild(guildId);
    const lines = [
      `**Antinuke:** ${g.enabled === false ? "OFF" : "ON"}`,
      `**Punishment:** ${an.getPunishment(guildId)}`,
      `**Log channel:** ${g.logs?.channel ? `<#${g.logs.channel}>` : "none"}`,
      `**Whitelisted users:** ${g.whitelist.users.length}`,
      `**Whitelisted roles:** ${g.whitelist.roles.length}`,
      `**Default threshold:** ${an.getThreshold(guildId, "BAN")}`,
      `**Default timeframe:** ${an.getTimeframe(guildId, "BAN")}ms`,
      "",
      "Use `modules` to see per-module status."
    ];
    message.reply({ content: lines.join("\n") });
  }
};
