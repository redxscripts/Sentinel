import { MODULE_MAP } from "../utils/modules.js";

export default {
  name: "timeframe",
  adminOnly: true,
  async execute(client, message, args) {
    const id = (args[0] || "").toUpperCase();
    const ms = parseInt(args[1], 10);
    if (!MODULE_MAP[id]) return message.reply(`Unknown module \`${id}\`.`);
    if (!Number.isInteger(ms) || ms < 1000) return message.reply("Timeframe must be at least 1000 ms.");

    await client.db.set(message.guild.id, (g) => {
      g.timeframe = g.timeframe || {};
      g.timeframe[id] = ms;
    });
    message.reply(`Timeframe for \`${id}\` set to **${ms}ms**.`);
  }
};
