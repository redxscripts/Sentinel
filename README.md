# Sentinel — Discord Antinuke Bot

A Discord antinuke bot that protects your server from raids, nukes, and malicious
moderators. It watches the audit log in real time and punishes anyone who crosses
configurable thresholds for destructive actions.

## Features (every module)

| Module ID          | Protects against                          |
| ------------------ | ----------------------------------------- |
| `BAN`              | Mass banning members                      |
| `UNBAN`            | Mass unbanning members                    |
| `KICK`             | Mass kicking members                      |
| `CHANNEL_CREATE`   | Mass channel creation                     |
| `CHANNEL_DELETE`   | Mass channel deletion                     |
| `CHANNEL_UPDATE`   | Mass channel editing                      |
| `ROLE_CREATE`      | Mass role creation                        |
| `ROLE_DELETE`      | Mass role deletion                        |
| `ROLE_UPDATE`      | Granting dangerous permissions to a role  |
| `GUILD_UPDATE`     | Renaming / reshaping / rebranding server  |
| `WEBHOOK_CREATE`   | Creating webhooks                         |
| `BOT_ADD`          | Inviting untrusted bots                   |
| `EMOJI_CREATE`     | Mass emoji / sticker creation             |
| `EMOJI_DELETE`     | Mass emoji / sticker deletion             |
| `MEMBER_ROLE`      | Granting admin / dangerous roles          |
| `INTEGRATION_CREATE` | Adding malicious integrations / apps    |

## Setup

```bash
npm install
```

Edit `config.json`:

- `token` — your bot token (or set `TOKEN` env var)
- `clientId` — your application id
- `owners` — array of user ids that are always immune
- `prefix` — command prefix (default `!`)
- `antinuke.default*` — defaults applied per server
- `database.path` — where guild settings are stored (JSON)
- `logs` — logging behavior

Then run:

```bash
npm start
```

The bot requires the **Guilds**, **Guild Members**, **Guild Moderation** and
**Guild Integrations** intents, plus the **View Audit Log** permission in every
server you want to protect.

## Commands (admin only)

```
!setup <on|off>                 Enable / disable antinuke for the server
!modules                        List every module and its status
!module <on|off> <id>           Toggle a single module
!punishment <ban|kick|demote|timeout|none>
!threshold <id> <number>        Actions within the timeframe that trigger
!timeframe <id> <ms>            Sliding time window for counting
!whitelist <add|remove|list> <user|role> <@target>
!logs <#channel|off>            Channel for punishment logs
!config                         Show current configuration
!reset                          Reset all configuration
!help                           Show all commands
```

## How it works

Every destructive action creates an entry in the Discord audit log. Sentinel
listens to `guildAuditLogEntryCreate`, maps the action to a module, and (unless
the executor is the server owner, a bot owner, or whitelisted) counts how many
times that module was triggered by the same user within the configured timeframe.
Once the threshold is exceeded, the configured punishment is applied and a log
entry is sent to the log channel.

## License

MIT
