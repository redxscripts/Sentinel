export default {
  name: "reset",
  adminOnly: true,
  async execute(client, message) {
    await client.db.set(message.guild.id, (g) => {
      g.enabled = null;
      g.punishment = null;
      g.modules = {};
      g.whitelist = { users: [], roles: [] };
      g.threshold = {};
      g.timeframe = {};
      g.logs = { channel: null };
    });
    message.reply("Configuration reset to defaults for this server.");
  }
};
