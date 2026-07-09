export default {
  name: "setup",
  adminOnly: true,
  async execute(client, message, args) {
    const mode = (args[0] || "on").toLowerCase();
    if (!["on", "off"].includes(mode)) return message.reply("Usage: setup <on|off>");
    await client.db.set(message.guild.id, (g) => {
      g.enabled = mode === "on";
    });
    message.reply(`Antinuke ${mode === "on" ? "enabled" : "disabled"} for this server.`);
  }
};
