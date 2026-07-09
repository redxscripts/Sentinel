export default {
  name: "whitelist",
  aliases: ["wl"],
  adminOnly: true,
  async execute(client, message, args) {
    const action = (args[0] || "").toLowerCase();
    const guildId = message.guild.id;

    if (action === "list") {
      const g = client.db.getGuild(guildId);
      const users = g.whitelist.users.map((id) => `<@${id}>`).join(", ") || "none";
      const roles = g.whitelist.roles.map((id) => `<@&${id}>`).join(", ") || "none";
      return message.reply(`**Whitelisted users:** ${users}\n**Whitelisted roles:** ${roles}`);
    }

    const kind = (args[1] || "").toLowerCase();
    if (!["user", "role"].includes(kind)) return message.reply("Usage: whitelist <add|remove|list> <user|role> <@target>");
    const target = message.mentions.users.first() || message.mentions.roles.first();
    if (!target) return message.reply("You must mention a user or role.");

    const list = kind === "user" ? "users" : "roles";
    const id = target.id;
    const arr = client.db.getGuild(guildId).whitelist[list];

    if (action === "add") {
      if (arr.includes(id)) return message.reply("Already whitelisted.");
      await client.db.set(guildId, (g) => g.whitelist[list].push(id));
      return message.reply(`Whitelisted ${kind} ${target}.`);
    }
    if (action === "remove") {
      await client.db.set(guildId, (g) => {
        g.whitelist[list] = g.whitelist[list].filter((x) => x !== id);
      });
      return message.reply(`Removed ${kind} ${target} from the whitelist.`);
    }
    return message.reply("Usage: whitelist <add|remove|list> <user|role> <@target>");
  }
};
