export default {
  name: "messageCreate",
  async execute(client, message) {
    if (message.author.bot) return;
    if (!message.guild) return;

    const prefix = client.config.prefix || "!";
    if (!message.content.startsWith(prefix)) return;

    const args = message.content.slice(prefix.length).trim().split(/ +/);
    const cmdName = args.shift()?.toLowerCase();
    if (!cmdName) return;

    const command = client.commands.get(cmdName);
    if (!command) return;

    const member = message.member;
    const isOwner = client.config.owners?.includes(member.id);
    const isGuildOwner = member.id === message.guild.ownerId;
    const isAdmin = member.permissions.has("Administrator");

    if (command.ownerOnly && !isOwner) {
      return message.reply("This command is restricted to bot owners.");
    }
    if (command.adminOnly && !isOwner && !isGuildOwner && !isAdmin) {
      return message.reply("You need Administrator permission to use this command.");
    }

    try {
      await command.execute(client, message, args);
    } catch (err) {
      console.error(`Command ${cmdName} failed:`, err);
      message.reply("An error occurred while running that command.").catch(() => {});
    }
  }
};
