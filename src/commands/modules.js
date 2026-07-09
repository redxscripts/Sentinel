import { MODULES } from "../utils/modules.js";

export default {
  name: "modules",
  adminOnly: true,
  async execute(client, message) {
    const an = client.antinuke;
    const guildId = message.guild.id;
    const enabled = an.isModuleEnabled(guildId, "BAN");
    const status = an.db.getGuild(guildId).enabled;
    const header = `Antinuke server status: **${status === false ? "OFF" : "ON"}**\n`;
    const lines = MODULES.map((m) => {
      const on = an.isModuleEnabled(guildId, m.id);
      const th = an.getThreshold(guildId, m.id);
      const icon = on ? "✅" : "❌";
      return `${icon} \`${m.id}\` — ${m.label} (threshold: ${th})`;
    });
    message.reply({ content: header + lines.join("\n") });
  }
};
