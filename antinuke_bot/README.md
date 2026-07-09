# Discord Antinuke Bot

A comprehensive anti-raid and anti-nuke protection bot for Discord servers.

## Features

🛡️ **Protection Against:**
- Mass bans
- Mass kicks
- Role deletions
- Channel deletions
- Webhook spam
- Mass role changes

📊 **Monitoring:**
- Real-time threat detection
- Configurable spam thresholds
- Detailed action logging
- Automatic threat response

⚙️ **Customization:**
- Per-guild configuration
- Adjustable thresholds
- Configurable time windows
- Protected roles and channels

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/redxscripts/Sentinel.git
   cd Sentinel/antinuke_bot
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Set up environment variables:**
   ```bash
   cp .env.example .env
   ```
   Then edit `.env` and add your Discord bot token.

4. **Create Discord Bot:**
   - Go to [Discord Developer Portal](https://discord.com/developers/applications)
   - Click "New Application"
   - Go to "Bot" section and click "Add Bot"
   - Copy the token and paste it in `.env`
   - Enable these Intents:
     - Server Members Intent
     - Message Content Intent
     - Guild Moderation (for ban/kick logs)

5. **Run the bot:**
   ```bash
   python bot.py
   ```

## Commands

### Admin Commands

#### Protection Management
- `!protect_guild` - Add current guild to protection list
- `!unprotect_guild` - Remove current guild from protection list
- `!protect_role <role>` - Protect a role from deletion
- `!unprotect_role <role>` - Remove protection from a role
- `!protect_channel <channel>` - Protect a channel from deletion
- `!unprotect_channel <channel>` - Remove protection from a channel

#### Configuration
- `!antinuke_enable` - Enable antinuke protection
- `!antinuke_disable` - Disable antinuke protection
- `!set_threshold <type> <value>` - Set spam threshold
  - Valid types: `ban_spam`, `kick_spam`, `role_spam`, `channel_spam`, `webhook_spam`
  - Example: `!set_threshold ban_spam 5`
- `!set_time_window <seconds>` - Set detection time window

#### Monitoring
- `!antinuke_status` - Show current antinuke status
- `!antinuke_logs [limit]` - Show recent antinuke actions (default: 10)

## Configuration

The bot uses a `antinuke_config.json` file for configuration. Example:

```json
{
    "protected_guilds": [123456789],
    "admin_roles": [],
    "protected_channels": [987654321],
    "protected_roles": [555666777],
    "thresholds": {
        "ban_spam": 5,
        "kick_spam": 5,
        "role_spam": 3,
        "channel_spam": 3,
        "webhook_spam": 5
    },
    "time_window": 10,
    "enabled": true
}
```

### Configuration Explanation

- **protected_guilds**: Guild IDs to protect
- **admin_roles**: Roles that bypass protection
- **protected_channels**: Channel IDs to protect from deletion
- **protected_roles**: Role IDs to protect from deletion
- **thresholds**: Number of actions needed to trigger protection
- **time_window**: Time period (seconds) for detecting spam
- **enabled**: Whether protection is active

## How It Works

1. **Detection**: Bot monitors audit logs for suspicious activities
2. **Analysis**: Compares action frequency against configured thresholds
3. **Response**: On threat detection:
   - Bans the offending user
   - Logs the action to `antinuke_actions.json`
   - Sends alert to server admins
4. **Cleanup**: Automatically clears old cooldown entries

## Permissions Required

The bot needs these permissions:
- ✅ Ban Members
- ✅ Manage Roles
- ✅ Manage Channels
- ✅ View Audit Log
- ✅ Send Messages
- ✅ Embed Links

## Logging

Actions are logged to `antinuke_actions.json` with timestamps and details:

```json
{
    "timestamp": "2024-01-15T10:30:45.123456",
    "guild_id": 123456789,
    "action": "threat_detected",
    "user": "Raider#0001",
    "reason": "Mass ban detected"
}
```

## Troubleshooting

### Bot not responding
- Check Discord token is valid
- Verify bot has required permissions
- Check server logs for errors

### Protection not working
- Confirm guild is added to `protected_guilds`
- Check `!antinuke_status` to verify it's enabled
- Verify bot role is higher than user roles

### Permission errors
- Ensure bot role has Ban Members permission
- Check role hierarchy in server settings
- Verify bot is at top of role list

## Advanced Usage

### Custom Thresholds for Different Guilds

```bash
!protect_guild
!set_threshold ban_spam 3
!set_time_window 5
```

### Protecting Critical Infrastructure

```bash
!protect_role @admin-role
!protect_role @moderator-role
!protect_channel #announcements
!protect_channel #important-logs
```

### Monitoring Raids

```bash
!antinuke_status
!antinuke_logs 50
```

## Performance Considerations

- Bot monitors all audit logs in real-time
- Minimal memory footprint with automatic cleanup
- Cooldown system prevents false positives
- Efficient JSON-based storage

## Security Best Practices

1. **Token Protection**: Never commit `.env` file
2. **Role Hierarchy**: Keep bot role at top
3. **Permissions**: Grant minimum required permissions
4. **Monitoring**: Regularly check `!antinuke_logs`
5. **Backups**: Regularly backup configuration files

## Contributing

Contributions are welcome! Please feel free to submit pull requests.

## Support

For issues and feature requests, please create an issue on GitHub.

## License

MIT License - See LICENSE file for details

## Disclaimer

This bot is provided as-is for server protection purposes. Ensure you have proper backups and understand Discord's Terms of Service.
