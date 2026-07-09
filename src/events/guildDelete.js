export default {
  name: "guildDelete",
  async execute(client, guild) {
    await client.db.deleteGuild(guild.id).catch(() => {});
  }
};
