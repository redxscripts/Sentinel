export default {
  name: "logs",
  adminOnly: true,
  async execute(client, message, args) {
    const arg = args[0];
    if (!arg) return message.reply("Usage: logs <#channel|off>");
    if (arg.toLowerCase() === "off") {
      await client.db.set(message.guild.id, (g) => {
        g.logs = g.logs || {};
        g.logs.channel = null;
      });
      return message.reply("Logging disabled.");
    }
    const channel = message.mentions.channels.first();
    if (!channel) return message.reply("Mention a channel. Example: logs #antinuke-logs");
    await client.db.set(message.guild.id, (g) => {
      g.logs = g.logs || {};
      g.logs.channel = channel.id;
    });
    message.reply(`Logs will be sent to ${channel}.`);
  }
};
