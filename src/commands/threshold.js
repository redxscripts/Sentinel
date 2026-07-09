import { MODULE_MAP } from "../utils/modules.js";

export default {
  name: "threshold",
  adminOnly: true,
  async execute(client, message, args) {
    const id = (args[0] || "").toUpperCase();
    const num = parseInt(args[1], 10);
    if (!MODULE_MAP[id]) return message.reply(`Unknown module \`${id}\`.`);
    if (!Number.isInteger(num) || num < 1) return message.reply("Threshold must be a positive integer.");

    await client.db.set(message.guild.id, (g) => {
      g.threshold = g.threshold || {};
      g.threshold[id] = num;
    });
    message.reply(`Threshold for \`${id}\` set to **${num}**.`);
  }
};
