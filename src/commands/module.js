import { MODULE_MAP } from "../utils/modules.js";

export default {
  name: "module",
  adminOnly: true,
  async execute(client, message, args) {
    const mode = (args[0] || "").toLowerCase();
    const id = (args[1] || "").toUpperCase();
    if (!["on", "off"].includes(mode)) return message.reply("Usage: module <on|off> <id>");
    if (!MODULE_MAP[id]) return message.reply(`Unknown module \`${id}\`. See \`modules\`.`);

    await client.db.set(message.guild.id, (g) => {
      g.modules[id] = mode === "on";
    });
    message.reply(`Module \`${id}\` is now **${mode === "on" ? "enabled" : "disabled"}**.`);
  }
};
