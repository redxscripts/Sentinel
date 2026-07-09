import { MODULES, PUNISHMENTS } from "../utils/modules.js";

export default {
  name: "help",
  aliases: ["commands"],
  adminOnly: true,
  async execute(client, message) {
    const prefix = client.config.prefix;
    const lines = [
      "`" + prefix + "setup <on|off>` - Enable/disable the antinuke for this server",
      "`" + prefix + "modules` - List all antinuke modules and their status",
      "`" + prefix + "module <on|off> <id>` - Toggle a specific module",
      "`" + prefix + "punishment <" + PUNISHMENTS.join("|") + ">` - Set the punishment",
      "`" + prefix + "threshold <id> <number>` - Set action threshold for a module",
      "`" + prefix + "timeframe <id> <ms>` - Set the time window (ms) for a module",
      "`" + prefix + "whitelist <add|remove> <user|role> <@target>` - Manage whitelist",
      "`" + prefix + "whitelist list` - Show the whitelist",
      "`" + prefix + "logs <#channel|off>` - Set the log channel",
      "`" + prefix + "config` - Show current configuration",
      "`" + prefix + "reset` - Reset all configuration for this server",
      "",
      "Module IDs: " + MODULES.map((m) => m.id).join(", ")
    ];
    message.reply({ content: lines.join("\n") });
  }
};
