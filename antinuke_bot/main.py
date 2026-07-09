import discord
from discord.ext import commands, tasks
import logging
import asyncio
from datetime import datetime, timedelta
from typing import Optional, Dict, List
import json
import os

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class AntinukeBot(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        self.config_file = "antinuke_config.json"
        self.action_log_file = "antinuke_actions.json"
        self.load_config()
        self.action_cooldown = {}
        self.suspicious_activity.start()

    def load_config(self):
        """Load configuration from JSON file"""
        if os.path.exists(self.config_file):
            with open(self.config_file, 'r') as f:
                self.config = json.load(f)
        else:
            self.config = {
                "protected_guilds": [],
                "admin_roles": [],
                "protected_channels": [],
                "protected_roles": [],
                "thresholds": {
                    "ban_spam": 5,
                    "kick_spam": 5,
                    "role_spam": 3,
                    "channel_spam": 3,
                    "webhook_spam": 5
                },
                "time_window": 10,
                "enabled": True
            }
            self.save_config()

    def save_config(self):
        """Save configuration to JSON file"""
        with open(self.config_file, 'w') as f:
            json.dump(self.config, f, indent=4)

    def log_action(self, guild_id: int, action: str, user: str, target: str = None, reason: str = None):
        """Log antinuke actions"""
        action_data = {
            "timestamp": datetime.now().isoformat(),
            "guild_id": guild_id,
            "action": action,
            "user": user,
            "target": target,
            "reason": reason
        }
        
        logs = []
        if os.path.exists(self.action_log_file):
            with open(self.action_log_file, 'r') as f:
                logs = json.load(f)
        
        logs.append(action_data)
        with open(self.action_log_file, 'w') as f:
            json.dump(logs, f, indent=4)

    @commands.Cog.listener()
    async def on_member_ban(self, guild: discord.Guild, user: discord.User):
        """Detect mass bans"""
        if not self.config["enabled"]:
            return

        guild_id = guild.id
        if guild_id not in self.config["protected_guilds"]:
            return

        try:
            async for entry in guild.audit_logs(action=discord.AuditLogAction.ban, limit=1):
                if entry.user.id == self.bot.user.id:
                    return

                key = f"{guild_id}:{entry.user.id}:ban"
                
                if key not in self.action_cooldown:
                    self.action_cooldown[key] = []
                
                self.action_cooldown[key].append(datetime.now())
                self.action_cooldown[key] = [t for t in self.action_cooldown[key] 
                                             if datetime.now() - t < timedelta(seconds=self.config["time_window"])]
                
                if len(self.action_cooldown[key]) > self.config["thresholds"]["ban_spam"]:
                    await self.handle_threat(guild, entry.user, "Mass ban detected", entry.reason)
        except Exception as e:
            logger.error(f"Error in on_member_ban: {e}")

    @commands.Cog.listener()
    async def on_member_remove(self, member: discord.Member):
        """Detect mass kicks"""
        if not self.config["enabled"]:
            return

        guild = member.guild
        guild_id = guild.id
        
        if guild_id not in self.config["protected_guilds"]:
            return

        try:
            async for entry in guild.audit_logs(action=discord.AuditLogAction.kick, limit=1):
                if entry.user.id == self.bot.user.id:
                    return

                key = f"{guild_id}:{entry.user.id}:kick"
                
                if key not in self.action_cooldown:
                    self.action_cooldown[key] = []
                
                self.action_cooldown[key].append(datetime.now())
                self.action_cooldown[key] = [t for t in self.action_cooldown[key] 
                                             if datetime.now() - t < timedelta(seconds=self.config["time_window"])]
                
                if len(self.action_cooldown[key]) > self.config["thresholds"]["kick_spam"]:
                    await self.handle_threat(guild, entry.user, "Mass kick detected", entry.reason)
        except Exception as e:
            logger.error(f"Error in on_member_remove: {e}")

    @commands.Cog.listener()
    async def on_guild_role_delete(self, role: discord.Role):
        """Detect mass role deletions"""
        if not self.config["enabled"]:
            return

        guild = role.guild
        guild_id = guild.id
        
        if guild_id not in self.config["protected_guilds"]:
            return
        
        if role.id in self.config["protected_roles"]:
            try:
                async for entry in guild.audit_logs(action=discord.AuditLogAction.role_delete, limit=1):
                    if entry.user.id == self.bot.user.id:
                        return
                    await self.handle_threat(guild, entry.user, f"Protected role deleted: {role.name}", None)
            except Exception as e:
                logger.error(f"Error in on_guild_role_delete: {e}")

    @commands.Cog.listener()
    async def on_guild_channel_delete(self, channel: discord.abc.GuildChannel):
        """Detect mass channel deletions"""
        if not self.config["enabled"]:
            return

        guild = channel.guild
        guild_id = guild.id
        
        if guild_id not in self.config["protected_guilds"]:
            return
        
        if channel.id in self.config["protected_channels"]:
            try:
                async for entry in guild.audit_logs(action=discord.AuditLogAction.channel_delete, limit=1):
                    if entry.user.id == self.bot.user.id:
                        return
                    await self.handle_threat(guild, entry.user, f"Protected channel deleted: {channel.name}", None)
            except Exception as e:
                logger.error(f"Error in on_guild_channel_delete: {e}")

    @commands.Cog.listener()
    async def on_webhooks_update(self, channel: discord.abc.GuildChannel):
        """Detect webhook spam"""
        if not self.config["enabled"]:
            return

        guild = channel.guild
        guild_id = guild.id
        
        if guild_id not in self.config["protected_guilds"]:
            return

        try:
            async for entry in guild.audit_logs(action=discord.AuditLogAction.webhook_create, limit=1):
                if entry.user.id == self.bot.user.id:
                    return

                key = f"{guild_id}:{entry.user.id}:webhook"
                
                if key not in self.action_cooldown:
                    self.action_cooldown[key] = []
                
                self.action_cooldown[key].append(datetime.now())
                self.action_cooldown[key] = [t for t in self.action_cooldown[key] 
                                             if datetime.now() - t < timedelta(seconds=self.config["time_window"])]
                
                if len(self.action_cooldown[key]) > self.config["thresholds"]["webhook_spam"]:
                    await self.handle_threat(guild, entry.user, "Webhook spam detected", None)
        except Exception as e:
            logger.error(f"Error in on_webhooks_update: {e}")

    async def handle_threat(self, guild: discord.Guild, threat_user: discord.User, reason: str, audit_reason: str):
        """Handle detected threats"""
        try:
            member = await guild.fetch_member(threat_user.id)
            
            # Log the action
            self.log_action(guild.id, "threat_detected", str(threat_user), None, reason)
            
            # Ban the user
            await member.ban(reason=f"Antinuke: {reason}")
            logger.info(f"Banned {threat_user} from {guild.name} for: {reason}")
            
            # Send alert to admin
            await self.send_alert(guild, threat_user, reason)
            
        except discord.Forbidden:
            logger.warning(f"No permission to ban {threat_user} in {guild.name}")
        except discord.NotFound:
            logger.warning(f"User {threat_user} not found in {guild.name}")
        except Exception as e:
            logger.error(f"Error handling threat: {e}")

    async def send_alert(self, guild: discord.Guild, user: discord.User, reason: str):
        """Send alert to server admins"""
        try:
            embed = discord.Embed(
                title="⚠️ Antinuke Alert",
                description=f"Threat detected and neutralized",
                color=discord.Color.red(),
                timestamp=datetime.now()
            )
            embed.add_field(name="User", value=f"{user.mention} ({user.id})", inline=False)
            embed.add_field(name="Reason", value=reason, inline=False)
            embed.add_field(name="Guild", value=guild.name, inline=False)
            
            # Find admin channel or send to server owner
            for channel in guild.text_channels:
                if channel.permissions_for(guild.me).send_messages:
                    await channel.send(embed=embed)
                    break
        except Exception as e:
            logger.error(f"Error sending alert: {e}")

    @tasks.loop(minutes=30)
    async def suspicious_activity(self):
        """Periodic check for suspicious activity"""
        logger.info("Running suspicious activity check...")
        # Clean up old cooldown entries
        current_time = datetime.now()
        for key in list(self.action_cooldown.keys()):
            self.action_cooldown[key] = [t for t in self.action_cooldown[key] 
                                         if current_time - t < timedelta(minutes=60)]
            if not self.action_cooldown[key]:
                del self.action_cooldown[key]

    @suspicious_activity.before_loop
    async def before_suspicious_activity(self):
        await self.bot.wait_until_ready()


class AntinukeCommands(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        self.antinuke_cog = None

    async def get_antinuke_cog(self):
        """Get antinuke cog instance"""
        if self.antinuke_cog is None:
            self.antinuke_cog = self.bot.get_cog("AntinukeBot")
        return self.antinuke_cog

    @commands.command(name="antinuke_enable")
    @commands.has_permissions(administrator=True)
    async def antinuke_enable(self, ctx):
        """Enable antinuke protection"""
        cog = await self.get_antinuke_cog()
        if cog:
            cog.config["enabled"] = True
            cog.save_config()
            await ctx.send("✅ Antinuke protection **enabled**")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="antinuke_disable")
    @commands.has_permissions(administrator=True)
    async def antinuke_disable(self, ctx):
        """Disable antinuke protection"""
        cog = await self.get_antinuke_cog()
        if cog:
            cog.config["enabled"] = False
            cog.save_config()
            await ctx.send("❌ Antinuke protection **disabled**")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="protect_guild")
    @commands.has_permissions(administrator=True)
    async def protect_guild(self, ctx):
        """Add current guild to protection list"""
        cog = await self.get_antinuke_cog()
        if cog:
            if ctx.guild.id not in cog.config["protected_guilds"]:
                cog.config["protected_guilds"].append(ctx.guild.id)
                cog.save_config()
                await ctx.send(f"✅ Guild **{ctx.guild.name}** is now protected")
            else:
                await ctx.send(f"ℹ️ Guild **{ctx.guild.name}** is already protected")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="unprotect_guild")
    @commands.has_permissions(administrator=True)
    async def unprotect_guild(self, ctx):
        """Remove current guild from protection list"""
        cog = await self.get_antinuke_cog()
        if cog:
            if ctx.guild.id in cog.config["protected_guilds"]:
                cog.config["protected_guilds"].remove(ctx.guild.id)
                cog.save_config()
                await ctx.send(f"✅ Guild **{ctx.guild.name}** is no longer protected")
            else:
                await ctx.send(f"ℹ️ Guild **{ctx.guild.name}** is not in protection list")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="protect_role")
    @commands.has_permissions(administrator=True)
    async def protect_role(self, ctx, role: discord.Role):
        """Protect a role from deletion"""
        cog = await self.get_antinuke_cog()
        if cog:
            if role.id not in cog.config["protected_roles"]:
                cog.config["protected_roles"].append(role.id)
                cog.save_config()
                await ctx.send(f"✅ Role **{role.name}** is now protected")
            else:
                await ctx.send(f"ℹ️ Role **{role.name}** is already protected")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="unprotect_role")
    @commands.has_permissions(administrator=True)
    async def unprotect_role(self, ctx, role: discord.Role):
        """Remove protection from a role"""
        cog = await self.get_antinuke_cog()
        if cog:
            if role.id in cog.config["protected_roles"]:
                cog.config["protected_roles"].remove(role.id)
                cog.save_config()
                await ctx.send(f"✅ Role **{role.name}** is no longer protected")
            else:
                await ctx.send(f"ℹ️ Role **{role.name}** is not in protection list")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="protect_channel")
    @commands.has_permissions(administrator=True)
    async def protect_channel(self, ctx, channel: discord.TextChannel):
        """Protect a channel from deletion"""
        cog = await self.get_antinuke_cog()
        if cog:
            if channel.id not in cog.config["protected_channels"]:
                cog.config["protected_channels"].append(channel.id)
                cog.save_config()
                await ctx.send(f"✅ Channel **{channel.mention}** is now protected")
            else:
                await ctx.send(f"ℹ️ Channel **{channel.mention}** is already protected")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="unprotect_channel")
    @commands.has_permissions(administrator=True)
    async def unprotect_channel(self, ctx, channel: discord.TextChannel):
        """Remove protection from a channel"""
        cog = await self.get_antinuke_cog()
        if cog:
            if channel.id in cog.config["protected_channels"]:
                cog.config["protected_channels"].remove(channel.id)
                cog.save_config()
                await ctx.send(f"✅ Channel **{channel.mention}** is no longer protected")
            else:
                await ctx.send(f"ℹ️ Channel **{channel.mention}** is not in protection list")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="set_threshold")
    @commands.has_permissions(administrator=True)
    async def set_threshold(self, ctx, action_type: str, value: int):
        """Set spam threshold for action types
        
        Valid action types: ban_spam, kick_spam, role_spam, channel_spam, webhook_spam
        """
        cog = await self.get_antinuke_cog()
        if cog:
            if action_type in cog.config["thresholds"]:
                cog.config["thresholds"][action_type] = value
                cog.save_config()
                await ctx.send(f"✅ **{action_type}** threshold set to **{value}**")
            else:
                valid = ", ".join(cog.config["thresholds"].keys())
                await ctx.send(f"❌ Invalid action type. Valid types: {valid}")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="set_time_window")
    @commands.has_permissions(administrator=True)
    async def set_time_window(self, ctx, seconds: int):
        """Set time window for spam detection (in seconds)"""
        cog = await self.get_antinuke_cog()
        if cog:
            cog.config["time_window"] = seconds
            cog.save_config()
            await ctx.send(f"✅ Time window set to **{seconds}** seconds")
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="antinuke_status")
    @commands.has_permissions(administrator=True)
    async def antinuke_status(self, ctx):
        """Show current antinuke status"""
        cog = await self.get_antinuke_cog()
        if cog:
            embed = discord.Embed(
                title="🛡️ Antinuke Status",
                color=discord.Color.green() if cog.config["enabled"] else discord.Color.red(),
                timestamp=datetime.now()
            )
            embed.add_field(name="Status", value="✅ Enabled" if cog.config["enabled"] else "❌ Disabled", inline=False)
            embed.add_field(name="Protected Guilds", value=len(cog.config["protected_guilds"]), inline=True)
            embed.add_field(name="Protected Roles", value=len(cog.config["protected_roles"]), inline=True)
            embed.add_field(name="Protected Channels", value=len(cog.config["protected_channels"]), inline=True)
            
            thresholds_text = "\n".join([f"{k}: {v}" for k, v in cog.config["thresholds"].items()])
            embed.add_field(name="Thresholds", value=f"```{thresholds_text}```", inline=False)
            embed.add_field(name="Time Window", value=f"{cog.config['time_window']} seconds", inline=False)
            
            await ctx.send(embed=embed)
        else:
            await ctx.send("❌ Antinuke cog not loaded")

    @commands.command(name="antinuke_logs")
    @commands.has_permissions(administrator=True)
    async def antinuke_logs(self, ctx, limit: int = 10):
        """Show recent antinuke actions"""
        cog = await self.get_antinuke_cog()
        if cog:
            try:
                with open(cog.action_log_file, 'r') as f:
                    all_logs = json.load(f)
                
                # Filter logs for current guild
                guild_logs = [log for log in all_logs if log.get('guild_id') == ctx.guild.id]
                recent_logs = guild_logs[-limit:]
                
                if not recent_logs:
                    await ctx.send("📝 No antinuke actions logged for this guild")
                    return
                
                embed = discord.Embed(
                    title="📋 Recent Antinuke Actions",
                    color=discord.Color.blue(),
                    timestamp=datetime.now()
                )
                
                for log in reversed(recent_logs):
                    timestamp = log.get('timestamp', 'N/A')
                    action = log.get('action', 'N/A')
                    user = log.get('user', 'Unknown')
                    reason = log.get('reason', 'No reason')
                    
                    embed.add_field(
                        name=f"{action} - {timestamp}",
                        value=f"User: {user}\nReason: {reason}",
                        inline=False
                    )
                
                await ctx.send(embed=embed)
            except FileNotFoundError:
                await ctx.send("📝 No logs found yet")
        else:
            await ctx.send("❌ Antinuke cog not loaded")


async def setup(bot):
    """Setup cogs"""
    await bot.add_cog(AntinukeBot(bot))
    await bot.add_cog(AntinukeCommands(bot))
