import discord
from discord.ext import commands
import os
from dotenv import load_dotenv
import logging
import asyncio

# Load environment variables
load_dotenv()

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Bot configuration
intents = discord.Intents.default()
intents.members = True
intents.guilds = True
intents.message_content = True
intents.guild_moderation = True

class AntinukeBot(commands.Bot):
    def __init__(self):
        super().__init__(
            command_prefix="!",
            intents=intents,
            help_command=commands.DefaultHelpCommand()
        )
        self.token = os.getenv('DISCORD_TOKEN')
        if not self.token:
            raise ValueError("DISCORD_TOKEN environment variable not set")

    async def setup_hook(self):
        """Load cogs on startup"""
        try:
            await self.load_cog()
            logger.info("Cogs loaded successfully")
        except Exception as e:
            logger.error(f"Error loading cogs: {e}")

    async def load_cog(self):
        """Load main cog"""
        try:
            await self.load_extension('main')
            logger.info("main.py loaded")
        except Exception as e:
            logger.error(f"Error loading main.py: {e}")

    async def on_ready(self):
        """Called when bot is ready"""
        logger.info(f"Bot logged in as {self.user.name} ({self.user.id})")
        logger.info(f"Connected to {len(self.guilds)} guild(s)")
        await self.change_presence(
            activity=discord.Activity(type=discord.ActivityType.watching, name="for raids 🛡️")
        )

    async def on_command_error(self, ctx, error):
        """Handle command errors"""
        if isinstance(error, commands.MissingPermissions):
            await ctx.send("❌ You don't have permission to use this command")
        elif isinstance(error, commands.MissingRequiredArgument):
            await ctx.send(f"❌ Missing required argument: {error.param}")
        elif isinstance(error, commands.BadArgument):
            await ctx.send(f"❌ Invalid argument: {error}")
        else:
            logger.error(f"Command error: {error}")
            await ctx.send(f"❌ An error occurred: {error}")

    async def start(self):
        """Start the bot"""
        try:
            await super().start(self.token)
        except discord.LoginFailure:
            logger.error("Invalid token provided")
        except Exception as e:
            logger.error(f"Error starting bot: {e}")


async def main():
    """Main entry point"""
    bot = AntinukeBot()
    async with bot:
        await bot.start()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Bot shutdown requested")
    except Exception as e:
        logger.error(f"Fatal error: {e}")
