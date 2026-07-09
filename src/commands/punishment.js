import { PUNISHMENTS } from "../utils/modules.js";

export default {
  name: "punishment",
  adminOnly: true,
  async execute(client, message, args) {
    const p = (args[0] || "").toLowerCase();
    if (!PUNISHMENTS.includes(p)) return message.reply(`Usage: punishment <${PUNISHMENTS.join("|")}>`);
    await client.db.set(message.guild.id, (g) => {
      g.punishment = p;
    });
    message.reply(`Punishment set to **${p}**.`);
  }
};
