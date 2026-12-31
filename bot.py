"""
ZESTO v12.0 — Ultimate Anti-Nuke + Fixed Backup/Restore + Complete Channel Logging
- FIXED: Backup auto-save sa bawat channel op + vault upload
- FIXED: Complete channel logging (create/delete/modify) kahit whitelisted/staff
- FIXED: Restore force-restore design sa existing channels + recreate missing
- Whitelist-gated channel operations + PIN-protected whitelist
- Channel design baseline + diff detection + PIN-protected changes
- Owner Lock, Safe Mode, Recovery Mode, Anti-Self-Nuke
"""

import os
import re
import json
import time
import asyncio
import hashlib
import logging
import urllib.request
import threading
from dataclasses import dataclass, field, asdict
from collections import deque
from typing import Optional

import discord
from discord import app_commands
from discord.ext import commands
from flask import Flask

log = logging.getLogger("zesto")
TOKEN = os.getenv("DISCORD_TOKEN", "")
GUILD_ID = int(os.getenv("GUILD_ID", "1587430308926718025"))
PANIC_PIN_HASH = os.getenv("PANIC_PIN_HASH", "")

# ---------------------------------------------------------------- config ---

@dataclass
class GuildConfig:
    admin_role_id: Optional[int] = None
    log_channel_id: Optional[int] = None
    vault_category_id: Optional[int] = None
    vault_log_channel_id: Optional[int] = None
    vault_evidence_channel_id: Optional[int] = None
    vault_alerts_channel_id: Optional[int] = None
    vault_backup_channel_id: Optional[int] = None
    vault_design_channel_id: Optional[int] = None
    guardian_role_id: Optional[int] = None
    quarantine_role_id: Optional[int] = None
    whitelist: list = field(default_factory=list)
    blacklist: list = field(default_factory=list)
    watchlist: list = field(default_factory=list)
    locked_admins: list = field(default_factory=list)
    raid_mode: bool = False
    freeze: bool = False
    panic: bool = False
    lockdown: bool = False
    safe_mode: bool = False
    role_lock: bool = False
    design_lock: bool = False
    invite_guard: bool = False
    recovery_mode: bool = False
    panic_pin_hash: str = ""
    max_channel_actions: int = 3
    max_role_actions: int = 3
    max_webhook_actions: int = 3
    max_ban_actions: int = 3
    max_kick_actions: int = 4
    max_timeout_actions: int = 4
    max_emoji_actions: int = 4
    max_sticker_actions: int = 4
    max_invite_actions: int = 4
    max_thread_actions: int = 5
    max_role_assign: int = 6
    max_unknown_role: int = 2
    max_joins: int = 8
    max_msg_len: int = 2000
    max_mentions: int = 8
    msg_cooldown: float = 3.0
    max_edits: int = 6
    auto_punish: bool = True
    auto_snapshot: bool = True
    undo_window: int = 180
    admin_burst_limit: int = 5
    admin_burst_window: float = 10.0
    min_account_age_days: int = 3
    action_quarantine_enabled: bool = True
    auto_lock_on_nuke: bool = True
    require_pin_for_destructive: bool = True
    backup_before_admin_action: bool = True
    design_protection: bool = True
    design_kick_on_change: bool = True
    design_kick_on_delete: bool = True
    design_kick_on_create: bool = True
    design_pin_required: bool = True
    design_max_pin_attempts: int = 3
    design_auto_restore: bool = True
    whitelist_only_channels: bool = True
    whitelist_pin_required: bool = True
    auto_remove_roles_on_channel_op: bool = True
    admin_bypass_channel_ops: bool = False
    whitelist_pin_attempts: int = 3
    # v12.0 — auto backup on channel ops
    auto_backup_on_channel_op: bool = True
    backup_to_vault: bool = True

    @classmethod
    def load(cls, path: str, gid: int) -> "GuildConfig":
        try:
            data = json.load(open(path))
            return cls(**data.get(str(gid), {}))
        except Exception:
            return cls()

    def save(self, path: str, gid: int):
        try:
            data = {}
            if os.path.exists(path):
                data = json.load(open(path))
            data[str(gid)] = asdict(self)
            json.dump(data, open(path, "w"), indent=2)
        except Exception as e:
            log.warning("save failed: %s", e)

CONFIG_PATH = "zesto_config.json"
BACKUP_DIR = "backups"

# ------------------------------------------------------------- utilities ---

def now() -> float:
    return time.monotonic()

def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

def is_staff(member: Optional[discord.Member], cfg: GuildConfig) -> bool:
    if member is None or not isinstance(member, discord.Member):
        return False
    if member.id in cfg.whitelist:
        return True
    if cfg.admin_role_id and cfg.admin_role_id in {r.id for r in member.roles}:
        return True
    return member.guild_permissions.administrator

def is_owner(member: Optional[discord.Member]) -> bool:
    if member is None or not isinstance(member, discord.Member):
        return False
    return member.id == member.guild.owner_id

def is_locked_admin(member: Optional[discord.Member], cfg: GuildConfig) -> bool:
    return member is not None and member.id in cfg.locked_admins

def is_blacklisted(member: Optional[discord.Member], cfg: GuildConfig) -> bool:
    return member is not None and member.id in cfg.blacklist

def is_whitelisted(member: Optional[discord.Member], cfg: GuildConfig) -> bool:
    if member is None:
        return False
    return member.id in cfg.whitelist

def account_age_days(member: discord.Member) -> float:
    try:
        return (time.time() - member.created_at.timestamp()) / 86400
    except Exception:
        return 999

class RateBucket:
    def __init__(self, limit: int, window: float = 10.0):
        self.limit = limit
        self.window = window
        self.hits: deque = deque()

    def hit(self) -> bool:
        t = now()
        while self.hits and t - self.hits[0] > self.window:
            self.hits.popleft()
        self.hits.append(t)
        return len(self.hits) > self.limit

    def count(self) -> int:
        t = now()
        while self.hits and t - self.hits[0] > self.window:
            self.hits.popleft()
        return len(self.hits)

# ------------------------------------------------------- action journal ---

@dataclass
class JournalEntry:
    kind: str
    action: str
    target_id: int
    data: dict = field(default_factory=dict)

class Journal:
    def __init__(self):
        self.entries: dict[int, list] = {}

    def add(self, attacker_id: int, entry: JournalEntry):
        self.entries.setdefault(attacker_id, []).append(entry)

    def take(self, attacker_id: int, since: float) -> list:
        all_entries = self.entries.get(attacker_id, [])
        out = [e for e in all_entries if e.data.get("t", 0) >= since]
        self.entries[attacker_id] = [e for e in all_entries if e.data.get("t", 0) < since]
        return out

def channel_design(c: discord.abc.GuildChannel) -> dict:
    try:
        overwrites = {str(k.id): (str(k.type), v.deny.value, v.allow.value)
                      for k, v in c.permission_overwrites.items()}
    except AttributeError:
        overwrites = {}
    return {
        "id": c.id,
        "name": c.name,
        "type": str(c.type),
        "position": getattr(c, "position", 0),
        "category": c.category.id if getattr(c, "category", None) else None,
        "topic": getattr(c, "topic", None),
        "nsfw": getattr(c, "nsfw", False),
        "slowmode": getattr(c, "slowmode_delay", 0),
        "overwrites": overwrites,
        "bitrate": getattr(c, "bitrate", None),
        "user_limit": getattr(c, "user_limit", None),
        "t": time.time(),
    }

def channel_snapshot(c: discord.abc.GuildChannel) -> dict:
    d = channel_design(c)
    d.pop("id", None)
    return d

def design_diff(old: dict, new: dict) -> list:
    changes = []
    for k in ("name", "topic", "nsfw", "slowmode", "position", "category",
              "overwrites", "bitrate", "user_limit", "type"):
        if old.get(k) != new.get(k):
            changes.append(k)
    return changes

def role_snapshot(r: discord.Role) -> dict:
    return {
        "name": r.name, "color": str(r.color), "hoist": r.hoist,
        "permissions": r.permissions.value, "position": r.position,
        "mentionable": r.mentionable, "t": time.time(),
    }

# ------------------------------------------------------------------- bot ---

intents = discord.Intents.default()
intents.members = True
intents.message_content = True
intents.reactions = True
intents.emojis_and_stickers = True
intents.invites = True
intents.guilds = True
intents.moderation = True

bot = commands.Bot(command_prefix="!", intents=intents, help_command=None)

@dataclass
class GuildState:
    cfg: GuildConfig
    buckets: dict = field(default_factory=dict)
    joins: RateBucket = field(default_factory=lambda: RateBucket(8))
    suspects: dict = field(default_factory=dict)
    journal: Journal = field(default_factory=Journal)
    evidence: list = field(default_factory=list)
    edit_hits: dict = field(default_factory=dict)
    last_msg: dict = field(default_factory=dict)
    snapshot_done: bool = False
    last_backup: float = 0.0
    unknown_roles: dict = field(default_factory=dict)
    known_roles: set = field(default_factory=set)
    bot_join_times: dict = field(default_factory=dict)
    admin_buckets: dict = field(default_factory=dict)
    pending_actions: dict = field(default_factory=dict)
    last_owner_action: float = 0.0
    recovery_snapshot: Optional[dict] = None
    channel_designs: dict = field(default_factory=dict)
    pending_pin: dict = field(default_factory=dict)
    pin_attempts: dict = field(default_factory=dict)
    kicked_design: set = field(default_factory=set)
    pending_whitelist_pin: dict = field(default_factory=dict)
    whitelist_pin_attempts: dict = field(default_factory=dict)
    channel_op_blocked: set = field(default_factory=set)
    # v12.0 — backup tracking
    last_channel_backup: float = 0.0
    backup_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def bucket(self, key: str, limit: int) -> RateBucket:
        if key not in self.buckets:
            self.buckets[key] = RateBucket(limit)
        else:
            self.buckets[key].limit = limit
        return self.buckets[key]

    def admin_bucket(self, uid: int) -> RateBucket:
        if uid not in self.admin_buckets:
            self.admin_buckets[uid] = RateBucket(self.cfg.admin_burst_limit,
                                                 self.cfg.admin_burst_window)
        return self.admin_buckets[uid]

states: dict[int, GuildState] = {}

def get_state(guild: discord.Guild) -> GuildState:
    if guild.id not in states:
        st = GuildState(cfg=GuildConfig.load(CONFIG_PATH, guild.id))
        st.known_roles = {r.id for r in guild.roles}
        states[guild.id] = st
    return states[guild.id]

def save_state(guild: discord.Guild):
    get_state(guild).cfg.save(CONFIG_PATH, guild.id)

def save_designs(guild: discord.Guild):
    st = get_state(guild)
    try:
        json.dump(st.channel_designs, open(f"designs_{guild.id}.json", "w"), indent=2)
    except Exception as e:
        log.warning("design save failed: %s", e)

def load_designs(guild: discord.Guild):
    st = get_state(guild)
    path = f"designs_{guild.id}.json"
    if os.path.exists(path):
        try:
            st.channel_designs = json.load(open(path))
        except Exception:
            st.channel_designs = {}

LOG_TYPES = {
    "nuke": "⚡ Nuke action",
    "nukeattempt": "💥 Nuke attempt",
    "undo": "♻️ Undo / restore",
    "restore": "🏗️ Full server restore",
    "permission": "🔐 Permission change",
    "invite": "✉️ Invite change",
    "guild": "🏠 Guild change",
    "action": "📝 Server action",
    "member": "👥 Member join/leave",
    "message": "💬 Message event",
    "role": "🎭 Role change",
    "channel": "📺 Channel change",
    "channelcreate": "📺 Channel created",
    "channeldelete": "🗑️ Channel deleted",
    "channelmodify": "✏️ Channel modified",
    "webhook": "🔗 Webhook change",
    "ban": "🔨 Ban/kick/timeout",
    "raid": "🚨 Raid / lockdown",
    "security": "🛡️ Security / self-defense",
    "system": "⚙️ Bot system",
    "unknownrole": "❓ Unknown role giver",
    "evidence": "📎 Evidence",
    "watch": "👁️ Watchlist alert",
    "blacklist": "🚫 Blacklist",
    "botcheck": "🤖 Bot check",
    "inviteguard": "✉️ Invite guard",
    "vault": "🗄️ Vault event",
    "compromised": "🔓 Compromised account",
    "safemode": "🛑 Safe mode",
    "ownerlock": "🔒 Owner lock",
    "recovery": "🏥 Recovery mode",
    "adminburst": "⚡ Admin burst",
    "pin": "🔑 Panic PIN",
    "rolelock": "🔐 Role lock",
    "quarantine": "⏸️ Action quarantine",
    "design": "🎨 Channel design change",
    "designkick": "👢 Design kick",
    "designrestore": "♻️ Design restore",
    "designlock": "🔐 Design lock",
    "channelop": "🚪 Channel operation",
    "unauthorizedchannel": "🚫 Unauthorized channel op",
    "whitelist": "✅ Whitelist change",
    "backup": "💾 Backup",
}

class LogSystem:
    def __init__(self):
        os.makedirs("logs", exist_ok=True)
        os.makedirs(BACKUP_DIR, exist_ok=True)

    def write(self, guild, ltype, title, desc, actor=None):
        rec = {"t": time.time(), "guild": guild.id, "type": ltype,
               "title": title, "desc": desc, "actor": str(actor) if actor else None}
        try:
            with open(f"logs/{guild.id}.jsonl", "a") as f:
                f.write(json.dumps(rec) + "\n")
        except Exception:
            pass

    def read(self, guild, ltype=None, n=50):
        path = f"logs/{guild.id}.jsonl"
        if not os.path.exists(path):
            return []
        out = []
        for line in open(path):
            try:
                r = json.loads(line)
            except Exception:
                continue
            if ltype and r.get("type") != ltype:
                continue
            out.append(r)
        return out[-n:]

LOGS = LogSystem()

def guess_type(embed) -> str:
    t = (embed.title or "").lower()
    if "channel created" in t: return "channelcreate"
    if "channel deleted" in t: return "channeldelete"
    if "channel modified" in t or "design change" in t: return "channelmodify"
    if "whitelist" in t: return "whitelist"
    if "unauthorized channel" in t: return "unauthorizedchannel"
    if "channel op" in t or "channel operation" in t: return "channelop"
    if "design kick" in t: return "designkick"
    if "design restore" in t: return "designrestore"
    if "design lock" in t: return "designlock"
    if "design" in t: return "design"
    if "compromised" in t: return "compromised"
    if "safe mode" in t or "safemode" in t: return "safemode"
    if "owner lock" in t: return "ownerlock"
    if "recovery" in t: return "recovery"
    if "admin burst" in t: return "adminburst"
    if "panic pin" in t: return "pin"
    if "role lock" in t: return "rolelock"
    if "quarantine" in t: return "quarantine"
    if "unknown role" in t: return "unknownrole"
    if "nuke attempt" in t: return "nukeattempt"
    if "nuke" in t: return "nuke"
    if "undo" in t: return "undo"
    if "restore" in t: return "restore"
    if "backup" in t: return "backup"
    if "raid" in t or "lockdown" in t or "panic" in t: return "raid"
    if "guardian" in t or "self-defense" in t or "vault" in t: return "security"
    if "permission" in t: return "permission"
    if "invite" in t: return "invite"
    if "guild" in t: return "guild"
    if "ban" in t or "kick" in t or "timeout" in t: return "ban"
    if "webhook" in t: return "webhook"
    if "role" in t: return "role"
    if "channel" in t: return "channel"
    if "watch" in t: return "watch"
    if "blacklist" in t: return "blacklist"
    if "bot" in t: return "botcheck"
    if "evidence" in t: return "evidence"
    return "action"

async def log_event(guild: discord.Guild, embed: discord.Embed):
    LOGS.write(guild, guess_type(embed), embed.title or "", embed.description or "")
    st = get_state(guild)
    for cid in (st.cfg.log_channel_id, st.cfg.vault_log_channel_id):
        if cid:
            ch = guild.get_channel(cid)
            if ch:
                try:
                    await ch.send(embed=embed)
                except discord.HTTPException:
                    pass

async def alert_admins(guild: discord.Guild, embed: discord.Embed):
    st = get_state(guild)
    LOGS.write(guild, guess_type(embed), embed.title or "", embed.description or "")
    for cid in (st.cfg.vault_alerts_channel_id, st.cfg.log_channel_id):
        if cid:
            ch = guild.get_channel(cid)
            if ch:
                try:
                    await ch.send(embed=embed)
                except discord.HTTPException:
                    pass

def red_embed(title, desc, color=0xE74C3C):
    return discord.Embed(title=title, description=desc, color=color,
                        timestamp=discord.utils.utcnow())

def green_embed(title, desc):
    return discord.Embed(title=title, description=desc, color=0x2ECC71,
                        timestamp=discord.utils.utcnow())

def blue_embed(title, desc):
    return discord.Embed(title=title, description=desc, color=0x3498DB,
                        timestamp=discord.utils.utcnow())

def orange_embed(title, desc):
    return discord.Embed(title=title, description=desc, color=0xE67E22,
                        timestamp=discord.utils.utcnow())

def purple_embed(title, desc):
    return discord.Embed(title=title, description=desc, color=0x9B59B6,
                        timestamp=discord.utils.utcnow())

# ------------------------------------------------- self-defense (bot) ---

async def ensure_guardian(guild: discord.Guild) -> Optional[discord.Role]:
    st = get_state(guild)
    cfg = st.cfg
    role = guild.get_role(cfg.guardian_role_id) if cfg.guardian_role_id else None
    if role is None:
        role = discord.utils.get(guild.roles, name="ZESTO GUARDIAN")
        if role is None:
            try:
                perms = discord.Permissions(administrator=True)
                role = await guild.create_role(
                    name="ZESTO GUARDIAN", permissions=perms,
                    hoist=True, mentionable=False,
                    reason="ZESTO guardian auto-create")
            except discord.HTTPException as e:
                log.warning("guardian create failed: %s", e)
                return None
        try:
            await role.edit(position=len(guild.roles) - 1, reason="ZESTO guardian top")
        except discord.HTTPException:
            pass
        cfg.guardian_role_id = role.id
        save_state(guild)
    else:
        if not role.permissions.administrator:
            try:
                perms = discord.Permissions(administrator=True)
                await role.edit(permissions=perms, reason="ZESTO guardian restore")
            except discord.HTTPException:
                pass
        try:
            await role.edit(position=len(guild.roles) - 1, reason="ZESTO guardian top")
        except discord.HTTPException:
            pass
    try:
        me = guild.get_member(bot.user.id)
        if me and role not in me.roles:
            await me.add_roles(role, reason="ZESTO self-defense")
    except discord.HTTPException:
        pass
    return role

async def ensure_vault(guild: discord.Guild) -> Optional[discord.CategoryChannel]:
    st = get_state(guild)
    cfg = st.cfg
    cat = guild.get_channel(cfg.vault_category_id) if cfg.vault_category_id else None
    if cat is None:
        cat = discord.utils.get(guild.categories, name="ZESTO VAULT")
        if cat is None:
            try:
                cat = await guild.create_category("ZESTO VAULT", reason="ZESTO vault auto-create")
            except discord.HTTPException:
                return None
        cfg.vault_category_id = cat.id
        save_state(guild)

    async def ensure_channel(name, key, topic):
        cid = getattr(cfg, key)
        ch = guild.get_channel(cid) if cid else None
        if ch is None:
            ch = discord.utils.get(guild.text_channels, name=name)
            if ch is None:
                try:
                    ch = await guild.create_text_channel(
                        name, category=cat, topic=topic, reason="ZESTO vault auto-create")
                except discord.HTTPException:
                    return None
            setattr(cfg, key, ch.id)
            save_state(guild)
        return ch

    await ensure_channel("zesto-logs", "vault_log_channel_id", "ZESTO vault logs")
    await ensure_channel("zesto-evidence", "vault_evidence_channel_id", "ZESTO vault evidence")
    await ensure_channel("zesto-alerts", "vault_alerts_channel_id", "ZESTO vault alerts")
    await ensure_channel("zesto-backups", "vault_backup_channel_id", "ZESTO vault backups")
    await ensure_channel("zesto-design", "vault_design_channel_id", "ZESTO design history")
    return cat

async def protect_bot(guild: discord.Guild, actor_id: Optional[int]):
    st = get_state(guild)
    try:
        await guild.unban(guild.me, reason="ZESTO self-defense")
    except discord.HTTPException:
        pass
    if actor_id:
        member = guild.get_member(actor_id)
        if member:
            await quarantine(guild, member, st.cfg)
            st.suspects[actor_id] = {"since": now(), "actions": 1}
        await log_event(guild, red_embed(
            "🤖 BOT SELF-DEFENSE",
            f"Tinry i-ban ang bot! Agad na unban + quarantine sa <@{actor_id}>."))

async def protect_from_removal(guild: discord.Guild):
    await ensure_guardian(guild)
    await log_event(guild, red_embed(
        "🛡️ BOT PROTECTION",
        "Tinry alisin ang guardian role ng bot! Auto-restored."))

async def quarantine(guild: discord.Guild, member: discord.Member, cfg: GuildConfig) -> bool:
    try:
        roles = [r for r in member.roles
                 if not r.is_default() and r.id != cfg.quarantine_role_id
                 and r.id != cfg.guardian_role_id]
        if roles:
            await member.remove_roles(*roles, reason="ZESTO quarantine")
        return True
    except (discord.Forbidden, discord.HTTPException):
        return False

async def remove_all_roles(guild: discord.Guild, member: discord.Member,
                           reason: str) -> int:
    st = get_state(guild)
    cfg = st.cfg
    removed = 0
    try:
        roles = [r for r in member.roles
                 if not r.is_default() and r.id != cfg.guardian_role_id]
        if roles:
            await member.remove_roles(*roles, reason=reason)
            removed = len(roles)
    except (discord.Forbidden, discord.HTTPException) as e:
        log.warning("remove_all_roles failed: %s", e)
    return removed

# ------------------------------------ channel design protection ---

def check_pin(pin: str, cfg: GuildConfig) -> bool:
    stored = cfg.panic_pin_hash or PANIC_PIN_HASH
    if not stored:
        return False
    return sha256(pin) == stored

def can_do_channel_op(member: Optional[discord.Member], cfg: GuildConfig) -> bool:
    if member is None:
        return False
    if member.id == member.guild.owner_id:
        return True
    if is_whitelisted(member, cfg):
        return True
    if cfg.admin_bypass_channel_ops and member.guild_permissions.administrator:
        return True
    return False

async def punish_unauthorized_channel_op(guild: discord.Guild,
                                          actor: discord.Member,
                                          action: str,
                                          channel_name: str):
    st = get_state(guild)
    cfg = st.cfg
    removed = await remove_all_roles(
        guild, actor,
        reason=f"ZESTO: unauthorized channel {action} (#{channel_name})")
    st.suspects.setdefault(actor.id, {"since": now(), "actions": 0})
    st.suspects[actor.id]["actions"] += 1
    st.evidence.append({
        "t": time.time(), "actor": actor.id,
        "desc": f"unauthorized channel {action}: #{channel_name}"})
    await alert_admins(guild, red_embed(
        "🚫 UNAUTHORIZED CHANNEL OP",
        f"**Actor:** {actor.mention} (`{actor.id}`)\n"
        f"**Action:** {action} channel `#{channel_name}`\n"
        f"**Whitelisted?** ❌ No\n"
        f"**Roles removed:** {removed}\n"
        f"**Status:** Auto-quarantined (lahat ng roles tinanggal)."))
    await log_event(guild, red_embed(
        "🚫 CHANNEL OP BLOCKED",
        f"{actor.mention} ay nag-{action} ng channel `#{channel_name}` "
        f"ng hindi whitelisted. {removed} roles tinanggal."))
    return removed

async def restore_channel_design(guild: discord.Guild, channel_id: int,
                                  design: dict) -> bool:
    ch = guild.get_channel(channel_id)
    if ch is None:
        return False
    try:
        kwargs = {}
        if "name" in design and design["name"]:
            kwargs["name"] = design["name"]
        if "topic" in design and isinstance(ch, discord.TextChannel):
            kwargs["topic"] = design["topic"]
        if "nsfw" in design and isinstance(ch, discord.TextChannel):
            kwargs["nsfw"] = design["nsfw"]
        if "slowmode" in design and isinstance(ch, discord.TextChannel):
            kwargs["slowmode_delay"] = design["slowmode"]
        if "bitrate" in design and design["bitrate"] and isinstance(ch, discord.VoiceChannel):
            kwargs["bitrate"] = design["bitrate"]
        if "user_limit" in design and design["user_limit"] is not None and isinstance(ch, discord.VoiceChannel):
            kwargs["user_limit"] = design["user_limit"]
        if "position" in design:
            kwargs["position"] = design["position"]
        if "overwrites" in design:
            ow = {}
            for k, v in design["overwrites"].items():
                try:
                    target_id = int(k)
                    target = (guild.get_channel(target_id)
                              or guild.get_member(target_id)
                              or guild.get_role(target_id))
                    if target:
                        ow[target] = discord.PermissionOverwrite(
                            deny=discord.Permissions(v[1]),
                            allow=discord.Permissions(v[2]))
                except Exception:
                    pass
            if ow:
                kwargs["overwrites"] = ow
        if kwargs:
            await ch.edit(reason="ZESTO design restore", **kwargs)
        return True
    except discord.HTTPException as e:
        log.warning("design restore failed: %s", e)
        return False

async def kick_on_design_change(guild: discord.Guild, actor: discord.Member,
                                 channel: discord.abc.GuildChannel,
                                 changes: list, reason: str):
    st = get_state(guild)
    cfg = st.cfg
    if actor.id in st.kicked_design:
        return
    st.kicked_design.add(actor.id)
    await alert_admins(guild, red_embed(
        "🎨 CHANNEL DESIGN CHANGE",
        f"**Channel:** #{channel.name}\n**Actor:** {actor.mention} (`{actor.id}`)\n"
        f"**Changes:** `{', '.join(changes)}`\n"
        f"**Reason:** {reason}\n"
        f"**Action:** Auto-kick (walang PIN)."))
    try:
        await actor.kick(reason=f"ZESTO design protection: {reason}")
        await alert_admins(guild, orange_embed(
            "👢 DESIGN KICK",
            f"{actor.mention} (`{actor.id}`) ay na-kick dahil sa channel design change "
            f"na walang PIN."))
    except discord.HTTPException:
        pass

async def request_pin_for_design(guild: discord.Guild, actor: discord.Member,
                                  channel: discord.abc.GuildChannel,
                                  changes: list) -> bool:
    st = get_state(guild)
    cfg = st.cfg
    if not cfg.design_pin_required:
        return True
    if not (cfg.panic_pin_hash or PANIC_PIN_HASH):
        return True
    if actor.id == guild.me.id or actor.bot:
        return True
    if actor.id in cfg.whitelist:
        return True

    st.pending_pin[actor.id] = {
        "action": "design",
        "channel_id": channel.id,
        "changes": changes,
        "ts": time.time(),
        "attempts": st.pin_attempts.get(actor.id, 0),
    }
    try:
        await actor.send(
            f"🔑 **ZESTO PIN Required**\n"
            f"May nag-change ng design ng channel **#{channel.name}** "
            f"({', '.join(changes)}).\n"
            f"Kung ikaw ito, i-reply ang PIN: `/pin <PIN>`\n"
            f"⚠️ Kung mali ang PIN o walang reply → auto-kick.")
    except discord.HTTPException:
        pass
    try:
        await channel.send(
            f"🔑 {actor.mention} — PIN required para sa design change. "
            f"Mag-reply ng PIN sa DM ng bot.", delete_after=10)
    except discord.HTTPException:
        pass
    return False

async def handle_pin_submission(guild: discord.Guild, actor: discord.Member,
                                 pin: str) -> bool:
    st = get_state(guild)
    cfg = st.cfg
    attempts = st.pin_attempts.get(actor.id, 0)
    if check_pin(pin, cfg):
        st.pin_attempts[actor.id] = 0
        pending = st.pending_pin.pop(actor.id, None)
        if pending:
            await log_event(guild, green_embed(
                "🔑 PIN ACCEPTED",
                f"{actor.mention} — tamang PIN para sa `{pending.get('changes')}`."))
        return True
    else:
        attempts += 1
        st.pin_attempts[actor.id] = attempts
        if attempts >= cfg.design_max_pin_attempts:
            await alert_admins(guild, red_embed(
                "🚫 PIN ATTEMPTS EXCEEDED",
                f"{actor.mention} — {attempts} maling PIN attempt. Auto-kick + lock."))
            await lock_admin_account(guild, actor, "PIN attempts exceeded",
                                     f"{attempts} wrong PIN attempts")
            try:
                await actor.kick(reason="ZESTO: PIN attempts exceeded")
            except discord.HTTPException:
                pass
            st.pin_attempts[actor.id] = 0
        return False

async def handle_whitelist_pin(guild: discord.Guild, actor: discord.Member,
                                target_id: int, pin: str) -> bool:
    st = get_state(guild)
    cfg = st.cfg
    attempts = st.whitelist_pin_attempts.get(actor.id, 0)
    if check_pin(pin, cfg):
        st.whitelist_pin_attempts[actor.id] = 0
        st.pending_whitelist_pin.pop(actor.id, None)
        if target_id not in cfg.whitelist:
            cfg.whitelist.append(target_id)
            save_state(guild)
        await log_event(guild, green_embed(
            "✅ WHITELIST ADDED (PIN verified)",
            f"**Target:** <@{target_id}>\n**By:** {actor.mention}\n"
            f"**PIN:** ✅ verified"))
        return True
    else:
        attempts += 1
        st.whitelist_pin_attempts[actor.id] = attempts
        if attempts >= cfg.whitelist_pin_attempts:
            await alert_admins(guild, red_embed(
                "🚫 WHITELIST PIN ATTEMPTS EXCEEDED",
                f"{actor.mention} — {attempts} maling PIN attempt sa whitelist. "
                f"Auto-kick + lock."))
            await lock_admin_account(guild, actor, "Whitelist PIN attempts exceeded",
                                     f"{attempts} wrong PIN attempts")
            try:
                await actor.kick(reason="ZESTO: whitelist PIN attempts exceeded")
            except discord.HTTPException:
                pass
            st.whitelist_pin_attempts[actor.id] = 0
        return False

# ------------------------------------ backup / restore (FIXED) ---

async def make_backup(guild: discord.Guild, upload: bool = True) -> dict:
    """Full backup — channels, roles, emojis, stickers + upload sa vault."""
    st = get_state(guild)
    cfg = st.cfg
    os.makedirs(BACKUP_DIR, exist_ok=True)

    channels = []
    for c in guild.channels:
        if isinstance(c, (discord.TextChannel, discord.VoiceChannel, discord.CategoryChannel)):
            try:
                overwrites = {}
                for k, v in c.permission_overwrites.items():
                    try:
                        overwrites[str(k.id)] = [str(k.type), v.deny.value, v.allow.value]
                    except Exception:
                        pass
                channels.append({
                    "id": c.id,
                    "name": c.name,
                    "type": str(c.type),
                    "position": getattr(c, "position", 0),
                    "category": c.category.id if getattr(c, "category", None) else None,
                    "topic": getattr(c, "topic", None),
                    "nsfw": getattr(c, "nsfw", False),
                    "slowmode": getattr(c, "slowmode_delay", 0),
                    "overwrites": overwrites,
                    "bitrate": getattr(c, "bitrate", None),
                    "user_limit": getattr(c, "user_limit", None),
                })
            except Exception as e:
                log.warning("channel backup failed: %s", e)

    roles = []
    for r in guild.roles:
        if r.is_default() or r.id == cfg.guardian_role_id:
            continue
        try:
            roles.append({
                "id": r.id,
                "name": r.name,
                "color": str(r.color),
                "hoist": r.hoist,
                "permissions": r.permissions.value,
                "position": r.position,
                "mentionable": r.mentionable,
            })
        except Exception as e:
            log.warning("role backup failed: %s", e)

    emojis = []
    for e in guild.emojis:
        try:
            emojis.append({"name": e.name, "url": str(e.url), "id": e.id})
        except Exception:
            pass

    stickers = []
    for s in guild.stickers:
        try:
            stickers.append({"name": s.name, "url": str(s.url), "id": s.id})
        except Exception:
            pass

    data = {
        "guild_id": guild.id,
        "guild_name": guild.name,
        "t": time.time(),
        "channels": channels,
        "roles": roles,
        "emojis": emojis,
        "stickers": stickers,
        "categories": [
            {"id": c.id, "name": c.name, "position": c.position,
             "overwrites": {str(k.id): [str(k.type), v.deny.value, v.allow.value]
                            for k, v in c.permission_overwrites.items()}}
            for c in guild.categories
        ],
    }
    path = f"{BACKUP_DIR}/backup_{guild.id}.json"
    json.dump(data, open(path, "w"), indent=2)

    # Also save design baseline
    await snapshot_designs(guild, silent=True)

    # Upload sa vault backup channel
    if upload and cfg.backup_to_vault and cfg.vault_backup_channel_id:
        bch = guild.get_channel(cfg.vault_backup_channel_id)
        if bch:
            try:
                with open(path, "rb") as f:
                    await bch.send(
                        content=f"💾 **Backup** — {len(channels)} channels, "
                                f"{len(roles)} roles, {len(emojis)} emojis "
                                f"({time.strftime('%Y-%m-%d %H:%M:%S')})",
                        file=discord.File(f, filename=f"backup_{guild.id}.json"))
            except discord.HTTPException as e:
                log.warning("vault backup upload failed: %s", e)

    st.last_backup = time.time()
    return {"channels": len(channels), "roles": len(roles),
            "emojis": len(emojis), "stickers": len(stickers),
            "categories": len(data["categories"])}

async def restore_backup(guild: discord.Guild, interaction: Optional[discord.Interaction] = None,
                         reason: str = "manual") -> dict:
    """FIXED: Force-restore design sa existing channels + recreate missing + restore roles."""
    st = get_state(guild)
    cfg = st.cfg
    path = f"{BACKUP_DIR}/backup_{guild.id}.json"
    if not os.path.exists(path):
        if interaction:
            await interaction.followup.send("❌ Walang backup file.")
        return {"error": "no backup"}

    data = json.load(open(path))
    restored = {"channels_created": 0, "channels_restored": 0,
                "roles_created": 0, "roles_restored": 0,
                "emojis_created": 0, "categories_created": 0,
                "skipped": 0, "failed": 0}

    # ---- 1. Restore categories first ----
    existing_cats = {c.name.lower(): c for c in guild.categories}
    for cat_data in data.get("categories", []):
        name = cat_data["name"]
        if name.lower() in existing_cats:
            # Restore category overwrites
            try:
                ow = {}
                for k, v in cat_data.get("overwrites", {}).items():
                    try:
                        target_id = int(k)
                        target = (guild.get_channel(target_id)
                                  or guild.get_member(target_id)
                                  or guild.get_role(target_id))
                        if target:
                            ow[target] = discord.PermissionOverwrite(
                                deny=discord.Permissions(v[1]),
                                allow=discord.Permissions(v[2]))
                    except Exception:
                        pass
                if ow:
                    await existing_cats[name.lower()].edit(overwrites=ow,
                                                           reason="ZESTO restore")
                    restored["categories_created"] += 1
            except discord.HTTPException:
                restored["failed"] += 1
            continue
        try:
            new_cat = await guild.create_category(name, reason="ZESTO restore")
            restored["categories_created"] += 1
            existing_cats[name.lower()] = new_cat
        except discord.HTTPException:
            restored["failed"] += 1

    # ---- 2. Restore roles (force restore permissions/color/hoist) ----
    existing_roles = {r.name.lower(): r for r in guild.roles}
    for r_data in data.get("roles", []):
        name = r_data["name"]
        if name.lower() in existing_roles:
            # Force restore permissions/color/hoist
            r = existing_roles[name.lower()]
            try:
                color = discord.Colour.default()
                if r_data.get("color") and r_data["color"] != "#000000":
                    try:
                        color = discord.Colour(int(r_data["color"], 16))
                    except Exception:
                        pass
                await r.edit(
                    colour=color,
                    hoist=r_data["hoist"],
                    permissions=discord.Permissions(r_data["permissions"]),
                    mentionable=r_data["mentionable"],
                    reason="ZESTO restore")
                restored["roles_restored"] += 1
            except discord.HTTPException:
                restored["failed"] += 1
            continue
        try:
            color = discord.Colour.default()
            if r_data.get("color") and r_data["color"] != "#000000":
                try:
                    color = discord.Colour(int(r_data["color"], 16))
                except Exception:
                    pass
            new_r = await guild.create_role(
                name=name, colour=color, hoist=r_data["hoist"],
                permissions=discord.Permissions(r_data["permissions"]),
                mentionable=r_data["mentionable"], reason="ZESTO restore")
            restored["roles_created"] += 1
            existing_roles[name.lower()] = new_r
        except discord.HTTPException:
            restored["failed"] += 1

    # ---- 3. Restore channels (force restore design sa existing + recreate missing) ----
    existing_channels = {}
    for c in guild.channels:
        if isinstance(c, (discord.TextChannel, discord.VoiceChannel)):
            existing_channels[c.name.lower()] = c

    for c_data in data.get("channels", []):
        name = c_data["name"]
        cat = None
        if c_data.get("category"):
            cat = guild.get_channel(c_data["category"])
            if cat is None:
                cat = discord.utils.get(guild.categories, name="ZESTO VAULT")
        is_voice = c_data.get("type") and "voice" in c_data["type"].lower()

        # Build overwrites
        ow = {}
        for k, v in c_data.get("overwrites", {}).items():
            try:
                target_id = int(k)
                target = (guild.get_channel(target_id)
                          or guild.get_member(target_id)
                          or guild.get_role(target_id))
                if target:
                    ow[target] = discord.PermissionOverwrite(
                        deny=discord.Permissions(v[1]),
                        allow=discord.Permissions(v[2]))
            except Exception:
                pass

        if name.lower() in existing_channels:
            # FORCE RESTORE design sa existing channel
            ch = existing_channels[name.lower()]
            try:
                kwargs = {
                    "name": name,
                    "position": c_data.get("position", 0),
                    "overwrites": ow if ow else None,
                    "reason": "ZESTO restore",
                }
                if not is_voice:
                    kwargs["topic"] = c_data.get("topic")
                    kwargs["nsfw"] = c_data.get("nsfw", False)
                    kwargs["slowmode_delay"] = c_data.get("slowmode", 0)
                else:
                    if c_data.get("bitrate"):
                        kwargs["bitrate"] = c_data["bitrate"]
                    if c_data.get("user_limit") is not None:
                        kwargs["user_limit"] = c_data["user_limit"]
                # Remove None overwrites
                if kwargs.get("overwrites") is None:
                    kwargs.pop("overwrites", None)
                await ch.edit(**kwargs)
                restored["channels_restored"] += 1
            except discord.HTTPException as e:
                log.warning("channel restore failed for %s: %s", name, e)
                restored["failed"] += 1
            continue

        # Create missing channel
        try:
            if is_voice:
                new_ch = await guild.create_voice_channel(
                    name, category=cat, bitrate=c_data.get("bitrate") or 64000,
                    user_limit=c_data.get("user_limit") or 0,
                    overwrites=ow if ow else None,
                    reason="ZESTO restore")
            else:
                new_ch = await guild.create_text_channel(
                    name, category=cat, topic=c_data.get("topic"),
                    nsfw=c_data.get("nsfw", False),
                    slowmode_delay=c_data.get("slowmode", 0),
                    overwrites=ow if ow else None,
                    reason="ZESTO restore")
            restored["channels_created"] += 1
            existing_channels[name.lower()] = new_ch
        except discord.HTTPException as e:
            log.warning("channel create failed for %s: %s", name, e)
            restored["failed"] += 1

    # ---- 4. Restore emojis ----
    existing_emojis = {e.name.lower() for e in guild.emojis}
    for e_data in data.get("emojis", []):
        if e_data["name"].lower() in existing_emojis:
            restored["skipped"] += 1
            continue
        try:
            img = await asyncio.to_thread(
                lambda u=e_data["url"]: urllib.request.urlopen(u, timeout=10).read())
            await guild.create_custom_emoji(name=e_data["name"], image=img,
                                            reason="ZESTO restore")
            restored["emojis_created"] += 1
        except Exception as e:
            log.warning("emoji restore failed: %s", e)
            restored["failed"] += 1

    # ---- 5. Restore design baseline ----
    await snapshot_designs(guild, silent=True)

    # ---- 6. Log + report ----
    embed = discord.Embed(
        title="🏗️ FULL SERVER RESTORE",
        color=0x2ECC71,
        description=(
            f"**Reason:** {reason}\n"
            f"**Channels created:** {restored['channels_created']}\n"
            f"**Channels restored (design):** {restored['channels_restored']}\n"
            f"**Roles created:** {restored['roles_created']}\n"
            f"**Roles restored (perms):** {restored['roles_restored']}\n"
            f"**Categories created:** {restored['categories_created']}\n"
            f"**Emojis created:** {restored['emojis_created']}\n"
            f"**Skipped:** {restored['skipped']}\n"
            f"**Failed:** {restored['failed']}"),
        timestamp=discord.utils.utcnow())
    await log_event(guild, embed)
    if interaction:
        await interaction.followup.send(f"✅ Restored: {restored}")
    return restored

async def auto_backup_on_channel_op(guild: discord.Guild, action: str):
    """Auto-backup kapag may channel create/delete/modify (para hindi stale)."""
    st = get_state(guild)
    cfg = st.cfg
    if not cfg.auto_backup_on_channel_op:
        return
    if not cfg.auto_snapshot:
        return
    # Debounce — max 1 backup per 10 seconds
    if time.time() - st.last_channel_backup < 10:
        return
    st.last_channel_backup = time.time()
    try:
        async with st.backup_lock:
            data = await make_backup(guild)
            await log_event(guild, purple_embed(
                "💾 AUTO-BACKUP",
                f"Backup pagkatapos ng channel {action}: "
                f"{data['channels']} channels, {data['roles']} roles, "
                f"{data['emojis']} emojis."))
    except Exception as e:
        log.warning("auto backup failed: %s", e)

# ------------------------------------ compromised account protection ---

async def lock_admin_account(guild: discord.Guild, member: discord.Member,
                             reason: str, evidence: str = ""):
    st = get_state(guild)
    cfg = st.cfg
    if member.id not in cfg.locked_admins:
        cfg.locked_admins.append(member.id)
        save_state(guild)
    try:
        await make_backup(guild)
    except Exception:
        pass
    await alert_admins(guild, red_embed(
        "🔓 COMPROMISED ACCOUNT LOCKED",
        f"**Account:** {member.mention} (`{member.id}`)\n"
        f"**Reason:** {reason}\n"
        f"**Evidence:** {evidence or '—'}\n"
        f"**Status:** Naka-lock — bawal lahat ng destructive actions.\n"
        f"**Unlock:** `/unlockadmin @user <PIN>`"))
    await log_event(guild, red_embed(
        "🔒 OWNER LOCK",
        f"{member.mention} ay naka-lock dahil sa: {reason}"))

async def unlock_admin_account(guild: discord.Guild, member: discord.Member):
    st = get_state(guild)
    cfg = st.cfg
    if member.id in cfg.locked_admins:
        cfg.locked_admins.remove(member.id)
        save_state(guild)
        await log_event(guild, green_embed(
            "🔓 ADMIN UNLOCKED",
            f"{member.mention} ay na-unlock na."))
        return True
    return False

async def trigger_recovery(guild: discord.Guild, reason: str,
                           actor: Optional[discord.Member] = None):
    st = get_state(guild)
    cfg = st.cfg
    cfg.recovery_mode = True
    cfg.safe_mode = True
    cfg.lockdown = True
    cfg.freeze = True
    save_state(guild)

    locked = []
    for m in guild.members:
        if m.bot:
            continue
        if m.guild_permissions.administrator and m.id != guild.owner_id:
            if m.id not in cfg.locked_admins:
                cfg.locked_admins.append(m.id)
                locked.append(m)

    if actor and actor.id == guild.owner_id:
        if actor.id not in cfg.locked_admins:
            cfg.locked_admins.append(actor.id)
            locked.append(actor)

    save_state(guild)

    await alert_admins(guild, red_embed(
        "🏥 RECOVERY MODE ACTIVATED",
        f"**Reason:** {reason}\n"
        f"**Locked admins:** {len(locked)}\n"
        f"**Safe mode:** ON\n**Lockdown:** ON\n**Freeze:** ON\n"
        f"**Backup restore:** Auto-triggered\n"
        f"**Unlock:** `/recovery_off <PIN>`"))

    await restore_backup(guild, None, reason="recovery")

    await log_event(guild, red_embed(
        "🏥 RECOVERY MODE",
        f"Reason: {reason}\nActor: {actor.mention if actor else 'system'}"))

async def check_admin_burst(guild: discord.Guild, actor: discord.Member,
                            action_desc: str):
    st = get_state(guild)
    cfg = st.cfg
    if not cfg.admin_burst_limit:
        return False
    bucket = st.admin_bucket(actor.id)
    if bucket.hit():
        await alert_admins(guild, red_embed(
            "⚡ ADMIN BURST DETECTED",
            f"**Account:** {actor.mention} (`{actor.id}`)\n"
            f"**Action:** {action_desc}\n"
            f"**Burst count:** {bucket.count()} in {cfg.admin_burst_window:.0f}s\n"
            f"**Possible compromised account!**"))
        if cfg.auto_lock_on_nuke:
            await lock_admin_account(guild, actor, "Admin burst detected",
                                     f"{bucket.count()} destructive actions in {cfg.admin_burst_window:.0f}s")
        return True
    return False

async def is_action_blocked(guild: discord.Guild, actor: Optional[discord.abc.User],
                            action_key: str) -> bool:
    st = get_state(guild)
    cfg = st.cfg
    if actor is None:
        return False
    member = guild.get_member(actor.id) if isinstance(actor, discord.abc.User) else None
    if member is None:
        return False
    if member.id == guild.me.id or member.bot:
        return False

    if is_locked_admin(member, cfg):
        await alert_admins(guild, orange_embed(
            "🔒 LOCKED ADMIN ACTION BLOCKED",
            f"{member.mention} (`{member.id}`) ay naka-lock — `{action_key}` ay naka-block."))
        return True

    if cfg.safe_mode:
        await alert_admins(guild, orange_embed(
            "🛑 SAFE MODE BLOCK",
            f"{member.mention} (`{member.id}`) — `{action_key}` blocked by safe mode."))
        return True

    if cfg.role_lock and action_key in ("role", "roleassign", "unknownrole"):
        await alert_admins(guild, orange_embed(
            "🔐 ROLE LOCK",
            f"{member.mention} (`{member.id}`) — `{action_key}` blocked by role lock."))
        return True

    if is_staff(member, cfg):
        if await check_admin_burst(guild, member, action_key):
            return True

    return False

# ------------------------------------------------------- nuke undo engine ---

async def undo_attacker(guild: discord.Guild, attacker_id: int, since: float,
                        cfg: GuildConfig) -> list:
    undone = []
    entries = get_state(guild).journal.take(attacker_id, since)
    for e in entries:
        try:
            if e.kind == "channel" and e.action == "delete":
                d = e.data
                cat = guild.get_channel(d["category"]) if d.get("category") else None
                await guild.create_text_channel(
                    d["name"], category=cat, topic=d.get("topic"),
                    nsfw=d.get("nsfw", False), slowmode_delay=d.get("slowmode", 0),
                    reason="ZESTO undo")
                undone.append(f"restored #{d['name']} (channel)")
            elif e.kind == "channel" and e.action == "create":
                ch = guild.get_channel(e.target_id)
                if ch:
                    await ch.delete(reason="ZESTO undo")
                    undone.append(f"deleted spam channel #{ch.name}")
            elif e.kind == "role" and e.action == "delete":
                d = e.data
                color = discord.Colour.default()
                if d.get("color") and d["color"] != "#000000":
                    try:
                        color = discord.Colour(int(d["color"], 16))
                    except Exception:
                        pass
                await guild.create_role(
                    name=d["name"], colour=color, hoist=d["hoist"],
                    permissions=discord.Permissions(d["permissions"]),
                    mentionable=d["mentionable"], reason="ZESTO undo")
                undone.append(f"restored role @{d['name']}")
            elif e.kind == "role" and e.action == "create":
                r = guild.get_role(e.target_id)
                if r:
                    await r.delete(reason="ZESTO undo")
                    undone.append(f"deleted role @{r.name}")
            elif e.kind == "webhook":
                for wh in await guild.webhooks():
                    if wh.id == e.target_id:
                        await wh.delete(reason="ZESTO undo")
                        undone.append("deleted webhook")
                        break
            elif e.kind == "ban":
                await guild.unban(discord.Object(id=e.target_id), reason="ZESTO undo")
                undone.append(f"unbanned user {e.target_id}")
            elif e.kind == "emoji":
                em = discord.utils.get(guild.emojis, id=e.target_id)
                if em and e.action == "create":
                    await em.delete(reason="ZESTO undo")
                    undone.append(f"deleted emoji :{em.name}:")
            elif e.kind == "sticker":
                sk = discord.utils.get(guild.stickers, id=e.target_id)
                if sk and e.action == "create":
                    await sk.delete(reason="ZESTO undo")
                    undone.append("deleted sticker")
            elif e.kind == "thread":
                th = guild.get_thread(e.target_id) if e.target_id else None
                if th:
                    await th.delete(reason="ZESTO undo")
                    undone.append("deleted thread")
        except discord.HTTPException as ex:
            undone.append(f"undo failed ({e.kind}/{e.action}): {ex}")
    return undone

async def handle_action(guild: discord.Guild, actor: Optional[discord.abc.User],
                        key: str, limit: int, desc: str,
                        journal: Optional[JournalEntry] = None):
    st = get_state(guild)
    cfg = st.cfg
    if actor is None:
        return False
    if isinstance(actor, discord.Webhook):
        return False
    if await is_action_blocked(guild, actor, key):
        return True
    member = guild.get_member(actor.id)
    if is_staff(member, cfg):
        return False
    if cfg.freeze and key not in ("channel", "role", "webhook"):
        return False
    bucket = st.bucket(key, limit)
    if not bucket.hit():
        return False

    suspect = st.suspects.setdefault(actor.id, {"since": now(), "actions": 0})
    suspect["actions"] += 1
    if journal:
        st.journal.add(actor.id, journal)
    st.evidence.append({"t": time.time(), "actor": actor.id, "desc": desc})
    st.evidence = st.evidence[-200:]

    await log_event(guild, red_embed(
        "💥 NUKE ATTEMPT",
        f"**Action:** {desc}\n**Attacker:** {actor.mention} (`{actor.id}`)\n"
        f"**Total actions:** {suspect['actions']}\n"
        f"**Oras:** {time.strftime('%H:%M:%S')}"))

    if cfg.vault_evidence_channel_id:
        ech = guild.get_channel(cfg.vault_evidence_channel_id)
        if ech:
            try:
                await ech.send(embed=orange_embed(
                    "📎 Evidence",
                    f"**Actor:** {actor.mention} (`{actor.id}`)\n**Action:** {desc}\n"
                    f"**Time:** {time.strftime('%Y-%m-%d %H:%M:%S')}"))
            except discord.HTTPException:
                pass

    if cfg.auto_snapshot and not st.snapshot_done:
        st.snapshot_done = True
        try:
            data = await make_backup(guild)
            await log_event(guild, discord.Embed(
                title="📸 AUTO-SNAPSHOT", color=0x9B59B6,
                description=(f"Snapshot ng buong server bago ang nuke: "
                             f"{data['channels']} channels, {data['roles']} roles, "
                             f"{data['emojis']} emojis. `/restore` para ibalik."),
                timestamp=discord.utils.utcnow()))
        except Exception as e:
            log.warning("auto snapshot failed: %s", e)

    await log_event(guild, red_embed(
        "⚡ NUKE DETECTED",
        f"**Action:** {desc}\n**Attacker:** {actor.mention} (`{actor.id}`)\n"
        f"**Total actions:** {suspect['actions']}"))

    if cfg.auto_punish and member:
        ok = await quarantine(guild, member, cfg)
        if ok:
            await log_event(guild, red_embed(
                "🔒 QUARANTINED", f"{member.mention} — tinanggal lahat ng role."))
        undone = await undo_attacker(guild, actor.id, suspect["since"], cfg)
        if undone:
            await log_event(guild, discord.Embed(
                title="♻️ UNDO REPORT", color=0x2ECC71,
                description="\n".join(f"- {u}" for u in undone[:25]),
                timestamp=discord.utils.utcnow()))
    return True

# ------------------------------------------------------------- listeners ---

@bot.event
async def on_ready():
    log.info("ZESTO v12.0 online as %s", bot.user)
    for g in bot.guilds:
        try:
            await ensure_guardian(g)
            await ensure_vault(g)
            load_designs(g)
            st = get_state(g)
            if not st.channel_designs:
                await snapshot_designs(g, silent=True)
        except Exception as e:
            log.warning("startup failed sa %s: %s", g.id, e)
    log.info("✅ Bot ready. Slash commands registered via API (commands.json).")

async def snapshot_designs(guild: discord.Guild, silent: bool = False) -> int:
    st = get_state(guild)
    count = 0
    for ch in guild.channels:
        if isinstance(ch, (discord.TextChannel, discord.VoiceChannel, discord.CategoryChannel)):
            st.channel_designs[str(ch.id)] = channel_design(ch)
            count += 1
    save_designs(guild)
    if not silent:
        await log_event(guild, blue_embed(
            "🎨 DESIGN SNAPSHOT",
            f"Na-save ang design ng {count} channels. "
            f"Lahat ng changes ay kailangan ng PIN."))
    return count

@bot.event
async def on_guild_join(guild):
    get_state(guild)
    await ensure_guardian(guild)
    await ensure_vault(guild)
    await snapshot_designs(guild, silent=True)
    await make_backup(guild)
    await log_event(guild, blue_embed(
        "👋 ZESTO JOINED", f"ZESTO v12.0 ay naka-setup na sa **{guild.name}**."))

@bot.event
async def on_guild_remove(guild):
    log.warning("ZESTO inalis sa guild %s (%s)", guild.name, guild.id)

@bot.event
async def on_member_join(member: discord.Member):
    guild = member.guild
    st = get_state(guild)
    if member.id in st.cfg.blacklist:
        try:
            await member.kick(reason="ZESTO blacklist")
            await log_event(guild, red_embed(
                "🚫 BLACKLISTED JOIN", f"{member.mention} (`{member.id}`) — auto-kicked."))
            return
        except discord.HTTPException:
            pass
    if st.joins.hit():
        st.cfg.raid_mode = True
        save_state(guild)
        await log_event(guild, red_embed(
            "🚨 RAID MODE", f"Mabilisang joins! {member.mention} pumasok. "
            "Lockdown: bawal mag-create/delete ngayon."))
    if member.id in st.cfg.watchlist:
        await log_event(guild, orange_embed(
            "👁️ WATCHLIST JOIN", f"{member.mention} (`{member.id}`) ay pumasok. Watchlist alert!"))
    if member.bot:
        st.bot_join_times[member.id] = time.time()
        await log_event(guild, orange_embed(
            "🤖 BOT JOINED", f"{member.mention} (`{member.id}`) — bot na pumasok."))

@bot.event
async def on_message(message: discord.Message):
    if message.author.bot:
        return

    if isinstance(message.channel, discord.DMChannel):
        for g in bot.guilds:
            member = g.get_member(message.author.id)
            if not member:
                continue
            st = get_state(g)
            if member.id in st.pending_whitelist_pin:
                pending = st.pending_whitelist_pin[member.id]
                await handle_whitelist_pin(g, member, pending["target_id"],
                                           message.content.strip())
                return
            if member.id in st.pending_pin:
                await handle_pin_submission(g, member, message.content.strip())
                return
        return

    if not message.guild:
        return
    st = get_state(message.guild)
    cfg = st.cfg
    member = message.author

    if is_blacklisted(member, cfg):
        try:
            await message.delete()
        except discord.HTTPException:
            pass
        return

    if not is_staff(member, cfg):
        t = time.monotonic()
        last = st.last_msg.get(member.id)
        too_fast = last is not None and (t - last) < cfg.msg_cooldown
        st.last_msg[member.id] = t
        mentions = len(re.findall(r"<@!?\d+>", message.content))
        if too_fast or len(message.content) > cfg.max_msg_len or mentions > cfg.max_mentions:
            reason = (f"mabilis kang mag-chat ({cfg.msg_cooldown:.0f}s cooldown)"
                      if too_fast else "spam detected")
            try:
                await message.delete()
                await message.channel.send(
                    f"{member.mention} {reason} — tinanggal ang message.",
                    delete_after=5)
            except discord.HTTPException:
                pass
            st.suspects.setdefault(member.id, {"since": now(), "actions": 0})
            st.suspects[member.id]["actions"] += 1
            if st.suspects[member.id]["actions"] >= 5 and too_fast:
                await quarantine(message.guild, member, cfg)
                await log_event(message.guild, red_embed(
                    "💬 SPAM QUARANTINED",
                    f"{member.mention} — {st.suspects[member.id]['actions']} mabilisang "
                    f"messages sa loob ng {cfg.msg_cooldown:.0f}s cooldown."))

@bot.event
async def on_message_edit(before, after):
    if before.author.bot or not before.guild:
        return
    st = get_state(before.guild)
    if is_staff(before.author, st.cfg):
        return
    key = f"edit:{before.author.id}"
    bucket = st.edit_hits.get(key)
    if bucket is None:
        bucket = RateBucket(st.cfg.max_edits)
        st.edit_hits[key] = bucket
    if bucket.hit():
        await handle_action(before.guild, before.author, "edit",
                           st.cfg.max_edits, "message edit spam")

# ---- CHANNEL DELETE (FIXED: full logging + auto backup) ----
@bot.event
async def on_guild_channel_delete(channel):
    st = get_state(channel.guild)
    cfg = st.cfg
    actor = None
    async for e in fetch_audit(channel.guild, time.time() - 5):
        if e.action == discord.AuditLogAction.channel_delete and e.target and e.target.id == channel.id:
            actor = e.user
            break

    # Full log — kahit sino ang nag-delete
    actor_str = actor.mention if actor else "unknown"
    await log_event(channel.guild, orange_embed(
        "🗑️ CHANNEL DELETED",
        f"**Channel:** #{channel.name}\n"
        f"**Type:** {channel.type}\n"
        f"**Actor:** {actor_str}\n"
        f"**Time:** {time.strftime('%Y-%m-%d %H:%M:%S')}"))

    # v11.0 — whitelist gate
    if actor and cfg.whitelist_only_channels:
        member = channel.guild.get_member(actor.id)
        if member and not member.bot:
            if not can_do_channel_op(member, cfg):
                await punish_unauthorized_channel_op(
                    channel.guild, member, "delete", channel.name)
                baseline = st.channel_designs.get(str(channel.id))
                if baseline:
                    try:
                        cat = channel.guild.get_channel(baseline["category"]) if baseline.get("category") else None
                        if baseline.get("type") and "voice" in baseline["type"].lower():
                            await channel.guild.create_voice_channel(
                                baseline["name"], category=cat,
                                reason="ZESTO channel restore")
                        else:
                            await channel.guild.create_text_channel(
                                baseline["name"], category=cat,
                                topic=baseline.get("topic"),
                                nsfw=baseline.get("nsfw", False),
                                slowmode_delay=baseline.get("slowmode", 0),
                                reason="ZESTO channel restore")
                        await log_event(channel.guild, green_embed(
                            "♻️ CHANNEL RESTORED",
                            f"Na-restore ang #{baseline['name']} mula sa baseline."))
                    except discord.HTTPException:
                        pass
                await auto_backup_on_channel_op(channel.guild, "delete")
                return

    if actor:
        member = channel.guild.get_member(actor.id)
        if await is_action_blocked(channel.guild, actor, "channel_delete"):
            return
        if cfg.design_protection and cfg.design_kick_on_delete and member and not is_staff(member, cfg):
            await kick_on_design_change(channel.guild, member, channel, ["deleted"], "channel delete")
            await auto_backup_on_channel_op(channel.guild, "delete")
            return

    snap = channel_snapshot(channel)
    await handle_action(channel.guild, actor, "channel",
                       cfg.max_channel_actions,
                       f"deleted channel #{channel.name}",
                       JournalEntry("channel", "delete", channel.id, snap))
    await auto_backup_on_channel_op(channel.guild, "delete")

# ---- CHANNEL CREATE (FIXED: full logging + auto backup) ----
@bot.event
async def on_guild_channel_create(channel):
    st = get_state(channel.guild)
    cfg = st.cfg
    actor = None
    async for e in fetch_audit(channel.guild, time.time() - 5):
        if e.action == discord.AuditLogAction.channel_create and e.target and e.target.id == channel.id:
            actor = e.user
            break

    # Full log — kahit sino ang nag-create
    actor_str = actor.mention if actor else "unknown"
    await log_event(channel.guild, green_embed(
        "📺 CHANNEL CREATED",
        f"**Channel:** {channel.mention} (`#{channel.name}`)\n"
        f"**Type:** {channel.type}\n"
        f"**Category:** {channel.category.name if channel.category else 'None'}\n"
        f"**Actor:** {actor_str}\n"
        f"**Time:** {time.strftime('%Y-%m-%d %H:%M:%S')}"))

    # v11.0 — whitelist gate
    if actor and cfg.whitelist_only_channels:
        member = channel.guild.get_member(actor.id)
        if member and not member.bot:
            if not can_do_channel_op(member, cfg):
                await punish_unauthorized_channel_op(
                    channel.guild, member, "create", channel.name)
                try:
                    await channel.delete(reason="ZESTO: unauthorized channel create")
                except discord.HTTPException:
                    pass
                await auto_backup_on_channel_op(channel.guild, "create")
                return

    if actor:
        member = channel.guild.get_member(actor.id)
        if await is_action_blocked(channel.guild, actor, "channel_create"):
            return
        if cfg.design_protection and cfg.design_kick_on_create and member and not is_staff(member, cfg):
            await kick_on_design_change(channel.guild, member, channel, ["created"], "channel create")
            await auto_backup_on_channel_op(channel.guild, "create")
            return

    # Update design baseline para sa bagong channel
    st.channel_designs[str(channel.id)] = channel_design(channel)
    save_designs(channel.guild)

    await handle_action(channel.guild, actor, "channel", cfg.max_channel_actions,
                       f"created channel #{channel.name}",
                       JournalEntry("channel", "create", channel.id,
                                    channel_snapshot(channel)))
    await auto_backup_on_channel_op(channel.guild, "create")

# ---- CHANNEL UPDATE (FIXED: full logging + auto backup) ----
@bot.event
async def on_guild_channel_update(before, after):
    st = get_state(before.guild)
    cfg = st.cfg
    actor = None
    async for e in fetch_audit(before.guild, time.time() - 5):
        if e.action == discord.AuditLogAction.channel_update and e.target and e.target.id == after.id:
            actor = e.user
            break

    baseline = st.channel_designs.get(str(after.id))
    if baseline:
        new_design = channel_design(after)
        changes = design_diff(baseline, new_design)
        if changes:
            await log_event(before.guild, orange_embed(
                "✏️ CHANNEL MODIFIED",
                f"**Channel:** #{after.name}\n"
                f"**Changes:** `{', '.join(changes)}`\n"
                f"**Actor:** {actor.mention if actor else 'unknown'}"))
            if actor:
                member = before.guild.get_member(actor.id)
                if member and not member.bot:
                    if cfg.design_pin_required and (cfg.panic_pin_hash or PANIC_PIN_HASH):
                        if member.id not in cfg.whitelist:
                            allowed = await request_pin_for_design(
                                before.guild, member, after, changes)
                            if not allowed:
                                if cfg.design_auto_restore:
                                    await restore_channel_design(
                                        before.guild, after.id, baseline)
                                    await log_event(before.guild, green_embed(
                                        "♻️ DESIGN RESTORE",
                                        f"Na-restore ang design ng #{after.name} — "
                                        f"nag-aantay ng PIN."))
                                return
                    if cfg.design_kick_on_change and not is_staff(member, cfg):
                        await kick_on_design_change(
                            before.guild, member, after, changes, "design change")
                        if cfg.design_auto_restore:
                            await restore_channel_design(
                                before.guild, after.id, baseline)
                        return
                    if is_staff(member, cfg) and cfg.design_pin_required and member.id not in cfg.whitelist:
                        if cfg.design_kick_on_change:
                            await kick_on_design_change(
                                before.guild, member, after, changes,
                                "design change (admin without PIN)")
                            if cfg.design_auto_restore:
                                await restore_channel_design(
                                    before.guild, after.id, baseline)
                            return

    if before.permission_overwrites != after.permission_overwrites:
        await handle_action(before.guild, actor, "channel", cfg.max_channel_actions,
                           f"changed permissions of #{after.name}")
    await auto_backup_on_channel_op(before.guild, "modify")

@bot.event
async def on_guild_role_delete(role):
    st = get_state(role.guild)
    if st.cfg.guardian_role_id and role.id == st.cfg.guardian_role_id:
        st.cfg.guardian_role_id = None
        save_state(role.guild)
        await ensure_guardian(role.guild)
        await log_event(role.guild, red_embed(
            "🛡️ GUARDIAN RESTORED",
            "Tinry i-delete ang ZESTO GUARDIAN role! Nirere-create na."))
        return
    actor = None
    async for e in fetch_audit(role.guild, time.time() - 5):
        if e.action == discord.AuditLogAction.role_delete and e.target and e.target.id == role.id:
            actor = e.user
            break
    await handle_action(role.guild, actor, "role", st.cfg.max_role_actions,
                       f"deleted role @{role.name}",
                       JournalEntry("role", "delete", role.id, role_snapshot(role)))

@bot.event
async def on_guild_role_create(role):
    st = get_state(role.guild)
    actor = None
    async for e in fetch_audit(role.guild, time.time() - 5):
        if e.action == discord.AuditLogAction.role_create and e.target and e.target.id == role.id:
            actor = e.user
            break
    await handle_action(role.guild, actor, "role", st.cfg.max_role_actions,
                       f"created role @{role.name}",
                       JournalEntry("role", "create", role.id, role_snapshot(role)))
    st.known_roles.add(role.id)

@bot.event
async def on_guild_role_update(before, after):
    st = get_state(before.guild)
    if st.cfg.guardian_role_id and after.id == st.cfg.guardian_role_id:
        await ensure_guardian(before.guild)
        return
    if before.permissions != after.permissions or before.name != after.name:
        actor = None
        async for e in fetch_audit(before.guild, time.time() - 5):
            if e.action == discord.AuditLogAction.role_update and e.target and e.target.id == after.id:
                actor = e.user
                break
        await handle_action(before.guild, actor, "role", st.cfg.max_role_actions,
                           f"modified role @{after.name}")

@bot.event
async def on_guild_role_position_change(role):
    st = get_state(role.guild)
    actor = None
    async for e in fetch_audit(role.guild, time.time() - 5):
        if e.action == discord.AuditLogAction.role_update and e.target and e.target.id == role.id:
            actor = e.user
            break
    await handle_action(role.guild, actor, "role", st.cfg.max_role_actions,
                       f"moved role @{role.name}")

@bot.event
async def on_guild_webhook_create(webhook):
    st = get_state(webhook.guild)
    actor = None
    async for e in fetch_audit(webhook.guild, time.time() - 5):
        if e.action == discord.AuditLogAction.webhook_create and e.target and e.target.id == webhook.id:
            actor = e.user
            break
    await handle_action(webhook.guild, actor, "webhook", st.cfg.max_webhook_actions,
                       f"created webhook {webhook.name}",
                       JournalEntry("webhook", "create", webhook.id, {}))

@bot.event
async def on_guild_webhook_delete(webhook):
    st = get_state(webhook.guild)
    actor = None
    async for e in fetch_audit(webhook.guild, time.time() - 5):
        if e.action == discord.AuditLogAction.webhook_delete and e.target and e.target.id == webhook.id:
            actor = e.user
            break
    await handle_action(webhook.guild, actor, "webhook", st.cfg.max_webhook_actions,
                       f"deleted webhook {webhook.name}")

@bot.event
async def on_member_ban(guild, user):
    st = get_state(guild)
    actor = None
    async for e in fetch_audit(guild, time.time() - 5):
        if e.action == discord.AuditLogAction.ban and e.target and e.target.id == user.id:
            actor = e.user
            break
    if user.id == guild.me.id:
        await protect_bot(guild, actor.id if actor else None)
        return
    await handle_action(guild, actor, "ban", st.cfg.max_ban_actions,
                       f"banned {user}",
                       JournalEntry("ban", "ban", user.id, {}))

@bot.event
async def on_member_remove(member):
    guild = member.guild
    st = get_state(guild)
    if member.bot:
        return
    actor = None
    async for e in fetch_audit(guild, time.time() - 5):
        if e.action == discord.AuditLogAction.kick and e.target and e.target.id == member.id:
            actor = e.user
            break
    if actor:
        await handle_action(guild, actor, "kick", st.cfg.max_kick_actions,
                           f"kicked {member}")

@bot.event
async def on_member_update(before, after):
    st = get_state(before.guild)
    if is_staff(before, st.cfg):
        return

    if after.id == bot.user.id and before.roles != after.roles:
        await protect_from_removal(before.guild)
        return

    before_ids = {r.id for r in before.roles}
    after_ids = {r.id for r in after.roles}
    added = after_ids - before_ids
    if added:
        actor = None
        async for e in fetch_audit(before.guild, time.time() - 5):
            if e.action == discord.AuditLogAction.member_role_update and e.target and e.target.id == after.id:
                actor = e.user
                break
        if actor and actor.id != after.id:
            actor_member = before.guild.get_member(actor.id)
            if not is_staff(actor_member, st.cfg):
                st.unknown_roles.setdefault(actor.id, []).append(
                    {"role_id": list(added)[0], "target": after.id, "t": time.time()})
                if len(st.unknown_roles[actor.id]) >= st.cfg.max_unknown_role:
                    await log_event(before.guild, red_embed(
                        "❓ UNKNOWN ROLE GIVER",
                        f"{actor.mention} (`{actor.id}`) ay nagbigay ng role na hindi siya staff!\n"
                        f"Target: {after.mention}\n"
                        f"Total unknown role actions: {len(st.unknown_roles[actor.id])}"))
                    if st.cfg.auto_punish:
                        await quarantine(before.guild, actor_member, st.cfg)
        if actor:
            await handle_action(before.guild, actor, "roleassign",
                               st.cfg.max_role_assign,
                               f"changed roles of {after}")

    if before.timed_out_until != after.timed_out_until:
        actor = None
        async for e in fetch_audit(before.guild, time.time() - 5):
            if e.action == discord.AuditLogAction.member_update and e.target and e.target.id == after.id:
                actor = e.user
                break
        if actor:
            await handle_action(before.guild, actor, "timeout",
                               st.cfg.max_timeout_actions, f"timed out {after}")

@bot.event
async def on_guild_emojis_update(guild, before, after):
    st = get_state(guild)
    removed = {e.id for e in before} - {e.id for e in after}
    added = {e.id for e in after} - {e.id for e in before}
    actor = None
    async for e in fetch_audit(guild, time.time() - 5):
        if e.action in (discord.AuditLogAction.emoji_create, discord.AuditLogAction.emoji_delete):
            actor = e.user
            break
    if removed or added:
        await handle_action(guild, actor, "emoji", st.cfg.max_emoji_actions,
                           f"emojis: +{len(added)} -{len(removed)}")

@bot.event
async def on_guild_stickers_update(guild, before, after):
    st = get_state(guild)
    removed = {s.id for s in before} - {s.id for s in after}
    added = {s.id for s in after} - {s.id for s in before}
    actor = None
    async for e in fetch_audit(guild, time.time() - 5):
        if e.action in (discord.AuditLogAction.sticker_create, discord.AuditLogAction.sticker_delete):
            actor = e.user
            break
    if removed or added:
        await handle_action(guild, actor, "sticker", st.cfg.max_sticker_actions,
                           f"stickers: +{len(added)} -{len(removed)}")

@bot.event
async def on_guild_invites_update(guild, before, after):
    st = get_state(guild)
    actor = None
    async for e in fetch_audit(guild, time.time() - 5):
        if e.action in (discord.AuditLogAction.invite_create, discord.AuditLogAction.invite_delete):
            actor = e.user
            break
    if actor:
        await handle_action(guild, actor, "invite", st.cfg.max_invite_actions,
                           "invite created/deleted")

@bot.event
async def on_thread_create(thread):
    st = get_state(thread.guild)
    actor = thread.owner_id
    member = thread.guild.get_member(actor) if actor else None
    if member and not is_staff(member, st.cfg):
        await handle_action(thread.guild, member, "thread", st.cfg.max_thread_actions,
                           f"created thread #{thread.name}",
                           JournalEntry("thread", "create", thread.id, {}))

@bot.event
async def on_thread_delete(thread):
    st = get_state(thread.guild)
    actor = None
    async for e in fetch_audit(thread.guild, time.time() - 5):
        if e.action == discord.AuditLogAction.thread_delete and e.target and e.target.id == thread.id:
            actor = e.user
            break
    if actor:
        await handle_action(thread.guild, actor, "thread", st.cfg.max_thread_actions,
                           f"deleted thread #{thread.name}")

@bot.event
async def on_guild_update(before, after):
    st = get_state(before.guild)
    if before.name != after.name or before.icon != after.icon or before.description != after.description:
        actor = None
        async for e in fetch_audit(before.guild, time.time() - 5):
            if e.action == discord.AuditLogAction.guild_update:
                actor = e.user
                break
        member = guild_member(before.guild, actor)
        if actor and not is_staff(member, st.cfg):
            await handle_action(before.guild, actor, "guild", 2,
                               f"changed guild ({before.name} → {after.name})")

def guild_member(guild, user):
    if user is None:
        return None
    return guild.get_member(user.id)

async def fetch_audit(guild: discord.Guild, after: float):
    try:
        async for entry in guild.audit_logs(limit=50, oldest_first=False):
            if entry.created_at.timestamp() < after:
                break
            yield entry
    except (discord.Forbidden, discord.HTTPException):
        pass

# ---------------------------------------------------------- SLASH COMMANDS ---

@bot.tree.command(name="setup", description="Setup ZESTO sa server")
@app_commands.describe(channel="Channel para sa logs (default: current)")
async def setup_cmd(interaction: discord.Interaction, channel: Optional[discord.TextChannel] = None):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        if guild is None:
            return await interaction.followup.send("Server lang ito gumagana.", ephemeral=True)
        if not interaction.user.guild_permissions.administrator:
            return await interaction.followup.send("Kailangan ng Administrator.", ephemeral=True)
        cfg = get_state(guild).cfg
        ch = channel or interaction.channel
        cfg.log_channel_id = ch.id
        await ensure_guardian(guild)
        await ensure_vault(guild)
        await snapshot_designs(guild, silent=True)
        await make_backup(guild)
        save_state(guild)
        await interaction.followup.send(
            f"✅ Setup — logs sa {ch.mention}, GUARDIAN role + vault + design baseline + backup gumagana na.")
    except Exception as e:
        log.exception("setup failed")
        await interaction.followup.send(f"❌ Setup error: `{e}`")

@bot.tree.command(name="backup", description="Backup server (full — channels, roles, emojis, stickers)")
async def backup_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        data = await make_backup(guild)
        await interaction.followup.send(
            f"💾 Backup saved: {data['channels']} channels, {data['roles']} roles, "
            f"{data['emojis']} emojis, {data['stickers']} stickers, "
            f"{data['categories']} categories.\n"
            f"📁 File: `{BACKUP_DIR}/backup_{guild.id}.json`\n"
            f"📤 Uploaded sa vault: {'✅' if get_state(guild).cfg.backup_to_vault else '❌'}")
    except Exception as e:
        log.exception("backup failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="restore", description="Restore server mula sa backup (force restore lahat)")
async def restore_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        await restore_backup(guild, interaction, reason="manual restore")
    except Exception as e:
        log.exception("restore failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="status", description="ZESTO status ng server")
async def status_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        st = get_state(guild)
        cfg = st.cfg
        embed = discord.Embed(title="🛡️ ZESTO v12.0 Status", color=0x3498DB)
        embed.add_field(name="Raid mode", value="ON 🔒" if cfg.raid_mode else "off", inline=True)
        embed.add_field(name="Freeze", value="ON ❄️" if cfg.freeze else "off", inline=True)
        embed.add_field(name="Panic", value="ON 🚨" if cfg.panic else "off", inline=True)
        embed.add_field(name="Lockdown", value="ON 🔐" if cfg.lockdown else "off", inline=True)
        embed.add_field(name="Safe mode", value="ON 🛑" if cfg.safe_mode else "off", inline=True)
        embed.add_field(name="Design lock", value="ON 🎨" if cfg.design_lock else "off", inline=True)
        embed.add_field(name="Design protection", value="ON" if cfg.design_protection else "off", inline=True)
        embed.add_field(name="PIN required", value="ON 🔑" if cfg.design_pin_required else "off", inline=True)
        embed.add_field(name="Whitelist-only channels", value="ON 🚪" if cfg.whitelist_only_channels else "off", inline=True)
        embed.add_field(name="Admin bypass channels", value="ON 👑" if cfg.admin_bypass_channel_ops else "off", inline=True)
        embed.add_field(name="Auto-backup on channel op", value="ON 💾" if cfg.auto_backup_on_channel_op else "off", inline=True)
        embed.add_field(name="Backup to vault", value="ON 📤" if cfg.backup_to_vault else "off", inline=True)
        embed.add_field(name="Auto-punish", value="ON" if cfg.auto_punish else "off", inline=True)
        embed.add_field(name="Log channel", value=f"<#{cfg.log_channel_id}>" if cfg.log_channel_id else "—", inline=True)
        embed.add_field(name="Guardian role", value=f"<@&{cfg.guardian_role_id}>" if cfg.guardian_role_id else "—", inline=True)
        embed.add_field(name="Whitelist", value=str(len(cfg.whitelist)) + " users", inline=True)
        embed.add_field(name="Blacklist", value=str(len(cfg.blacklist)) + " users", inline=True)
        embed.add_field(name="Locked admins", value=str(len(cfg.locked_admins)), inline=True)
        embed.add_field(name="Designs saved", value=str(len(st.channel_designs)), inline=True)
        embed.add_field(name="Suspects", value=(
            "\n".join(f"<@{uid}> — {d['actions']} actions" for uid, d in list(st.suspects.items())[-5:])
            or "wala"), inline=False)
        await interaction.followup.send(embed=embed)
    except Exception as e:
        log.exception("status failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="designsnapshot", description="I-save ang current design ng lahat ng channels")
async def designsnapshot_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        count = await snapshot_designs(guild)
        await interaction.followup.send(
            f"🎨 Na-save ang design ng {count} channels. "
            f"Lahat ng changes ay kailangan ng PIN.")
    except Exception as e:
        log.exception("designsnapshot failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="designlock", description="Toggle design lock — block lahat ng channel changes")
async def designlock_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        cfg = get_state(guild).cfg
        cfg.design_lock = not cfg.design_lock
        save_state(guild)
        await interaction.followup.send(
            f"🎨 Design lock: {'ON — bawal lahat ng channel changes' if cfg.design_lock else 'off'}.")
    except Exception as e:
        log.exception("designlock failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="designdiff", description="Ipakita ang diff ng current vs baseline design")
async def designdiff_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        st = get_state(guild)
        diffs = []
        for ch in guild.channels:
            if not isinstance(ch, (discord.TextChannel, discord.VoiceChannel, discord.CategoryChannel)):
                continue
            baseline = st.channel_designs.get(str(ch.id))
            if not baseline:
                diffs.append(f"🆕 #{ch.name} — walang baseline (new channel)")
                continue
            new_design = channel_design(ch)
            changes = design_diff(baseline, new_design)
            if changes:
                diffs.append(f"⚠️ #{ch.name} — `{', '.join(changes)}`")
        await interaction.followup.send(
            "**🎨 Design Diff:**\n" + ("\n".join(diffs) or "✅ Lahat ay tugma sa baseline."))
    except Exception as e:
        log.exception("designdiff failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="designrestore", description="I-restore ang lahat ng channels sa baseline design")
async def designrestore_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        st = get_state(guild)
        restored = 0
        for ch in guild.channels:
            baseline = st.channel_designs.get(str(ch.id))
            if baseline:
                ok = await restore_channel_design(guild, ch.id, baseline)
                if ok:
                    restored += 1
        await interaction.followup.send(
            f"♻️ Na-restore ang {restored} channels sa baseline design.")
    except Exception as e:
        log.exception("designrestore failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="setpin", description="Set ang PANIC PIN (owner only)")
@app_commands.describe(pin="Bagong PIN (4-12 chars)")
async def setpin_cmd(interaction: discord.Interaction, pin: str):
    await interaction.response.defer(ephemeral=True)
    try:
        guild = interaction.guild
        if interaction.user.id != guild.owner_id and not interaction.user.guild_permissions.administrator:
            return await interaction.followup.send("Owner/Admin lang.", ephemeral=True)
        if len(pin) < 4 or len(pin) > 12:
            return await interaction.followup.send("PIN ay dapat 4-12 characters.", ephemeral=True)
        cfg = get_state(guild).cfg
        cfg.panic_pin_hash = sha256(pin)
        save_state(guild)
        await interaction.followup.send(
            "🔑 PIN set na. Tandaan ito — kailangan ito para sa destructive actions.",
            ephemeral=True)
    except Exception as e:
        log.exception("setpin failed")
        await interaction.followup.send(f"❌ Error: `{e}`", ephemeral=True)

@bot.tree.command(name="pin", description="I-submit ang PIN")
@app_commands.describe(pin="Ang PIN mo")
async def pin_cmd(interaction: discord.Interaction, pin: str):
    await interaction.response.defer(ephemeral=True)
    try:
        guild = interaction.guild
        ok = await handle_pin_submission(guild, interaction.user, pin)
        if ok:
            await interaction.followup.send("✅ Tamang PIN — allowed.", ephemeral=True)
        else:
            await interaction.followup.send("❌ Mali ang PIN.", ephemeral=True)
    except Exception as e:
        log.exception("pin failed")
        await interaction.followup.send(f"❌ Error: `{e}`", ephemeral=True)

@bot.tree.command(name="safemode", description="Toggle safe mode — block lahat ng destructive actions")
async def safemode_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        cfg = get_state(guild).cfg
        cfg.safe_mode = not cfg.safe_mode
        save_state(guild)
        await interaction.followup.send(
            f"🛑 Safe mode: {'ON — lahat ng destructive actions blocked' if cfg.safe_mode else 'off'}.")
    except Exception as e:
        log.exception("safemode failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="lockadmin", description="Lock admin account (compromised)")
@app_commands.describe(user="Admin/owner to lock", reason="Reason")
async def lockadmin_cmd(interaction: discord.Interaction, user: discord.Member,
                        reason: Optional[str] = "Manual lock"):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        if interaction.user.id != guild.owner_id and not interaction.user.guild_permissions.administrator:
            return await interaction.followup.send("Owner/Admin lang.")
        await lock_admin_account(guild, user, reason)
        await interaction.followup.send(
            f"🔓 {user.mention} ay naka-lock na. `/unlockadmin @user <PIN>` para buksan.")
    except Exception as e:
        log.exception("lockadmin failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="unlockadmin", description="Unlock admin account gamit ang PIN")
@app_commands.describe(user="Admin to unlock", pin="PANIC PIN")
async def unlockadmin_cmd(interaction: discord.Interaction, user: discord.Member, pin: str):
    await interaction.response.defer(ephemeral=True)
    try:
        guild = interaction.guild
        cfg = get_state(guild).cfg
        if not check_pin(pin, cfg):
            return await interaction.followup.send("❌ Mali ang PIN.", ephemeral=True)
        ok = await unlock_admin_account(guild, user)
        if ok:
            await interaction.followup.send(f"✅ {user.mention} ay na-unlock na.", ephemeral=True)
        else:
            await interaction.followup.send("Hindi naka-lock.", ephemeral=True)
    except Exception as e:
        log.exception("unlockadmin failed")
        await interaction.followup.send(f"❌ Error: `{e}`", ephemeral=True)

@bot.tree.command(name="recovery", description="Trigger recovery mode — lock lahat + restore")
@app_commands.describe(reason="Reason")
async def recovery_cmd(interaction: discord.Interaction, reason: Optional[str] = "Manual recovery"):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        if interaction.user.id != guild.owner_id:
            return await interaction.followup.send("Owner lang.")
        await trigger_recovery(guild, reason, interaction.user)
        await interaction.followup.send(
            "🏥 Recovery mode activated. Lahat ng admins naka-lock, safe mode ON, backup restore triggered.")
    except Exception as e:
        log.exception("recovery failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="recovery_off", description="Off recovery mode gamit ang PIN")
@app_commands.describe(pin="PANIC PIN")
async def recovery_off_cmd(interaction: discord.Interaction, pin: str):
    await interaction.response.defer(ephemeral=True)
    try:
        guild = interaction.guild
        cfg = get_state(guild).cfg
        if not check_pin(pin, cfg):
            return await interaction.followup.send("❌ Mali ang PIN.", ephemeral=True)
        cfg.recovery_mode = False
        cfg.safe_mode = False
        cfg.lockdown = False
        cfg.freeze = False
        cfg.locked_admins = []
        save_state(guild)
        await interaction.followup.send(
            "✅ Recovery mode OFF. Lahat ng admins unlocked.", ephemeral=True)
    except Exception as e:
        log.exception("recovery_off failed")
        await interaction.followup.send(f"❌ Error: `{e}`", ephemeral=True)

@bot.tree.command(name="rolelock", description="Toggle role lock — block role changes")
async def rolelock_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    try:
        guild = interaction.guild
        cfg = get_state(guild).cfg
        cfg.role_lock = not cfg.role_lock
        save_state(guild)
        await interaction.followup.send(
            f"🔐 Role lock: {'ON — bawal role changes' if cfg.role_lock else 'off'}.")
    except Exception as e:
        log.exception("rolelock failed")
        await interaction.followup.send(f"❌ Error: `{e}`")

@bot.tree.command(name="channelgate", description="Toggle whitelist-only channel operations")
async def channelgate_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.whitelist_only_channels = not cfg.whitelist_only_channels
    save_state(guild)
    await interaction.followup.send(
        f"🚪 Whitelist-only channel ops: "
        f"{'ON — whitelisted lang ang pwedeng mag-create/delete' if cfg.whitelist_only_channels else 'off'}.")

@bot.tree.command(name="adminbypass", description="Toggle admin bypass sa channel ops")
async def adminbypass_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.admin_bypass_channel_ops = not cfg.admin_bypass_channel_ops
    save_state(guild)
    await interaction.followup.send(
        f"👑 Admin bypass sa channel ops: "
        f"{'ON' if cfg.admin_bypass_channel_ops else 'off (whitelist lang talaga)'}.")

@bot.tree.command(name="autobackup", description="Toggle auto-backup on channel operations")
async def autobackup_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.auto_backup_on_channel_op = not cfg.auto_backup_on_channel_op
    save_state(guild)
    await interaction.followup.send(
        f"💾 Auto-backup on channel op: "
        f"{'ON — backup pagkatapos ng bawat channel create/delete/modify' if cfg.auto_backup_on_channel_op else 'off'}.")

@bot.tree.command(name="vaultupload", description="Toggle backup upload sa vault channel")
async def vaultupload_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.backup_to_vault = not cfg.backup_to_vault
    save_state(guild)
    await interaction.followup.send(
        f"📤 Backup upload sa vault: {'ON' if cfg.backup_to_vault else 'off'}.")

@bot.tree.command(name="whitelist", description="Add/remove user sa whitelist (PIN required)")
@app_commands.describe(user="User to whitelist/unwhitelist", pin="PANIC PIN (required to add)")
async def whitelist_cmd(interaction: discord.Interaction, user: discord.Member,
                        pin: Optional[str] = None):
    await interaction.response.defer(ephemeral=True)
    try:
        guild = interaction.guild
        cfg = get_state(guild).cfg
        if user.id in cfg.whitelist:
            cfg.whitelist.remove(user.id)
            save_state(guild)
            await log_event(guild, orange_embed(
                "➖ WHITELIST REMOVED",
                f"<@{user.id}> tinanggal sa whitelist ni {interaction.user.mention}."))
            return await interaction.followup.send(
                f"Removed {user.mention} sa whitelist.", ephemeral=True)
        if cfg.whitelist_pin_required and (cfg.panic_pin_hash or PANIC_PIN_HASH):
            if not pin:
                st = get_state(guild)
                st.pending_whitelist_pin[interaction.user.id] = {
                    "target_id": user.id,
                    "ts": time.time(),
                    "attempts": st.whitelist_pin_attempts.get(interaction.user.id, 0),
                }
                try:
                    await interaction.user.send(
                        f"🔑 **ZESTO Whitelist PIN Required**\n"
                        f"Gusto mong i-whitelist si **{user}** (`{user.id}`).\n"
                        f"I-reply ang PIN: `/pin <PIN>`\n"
                        f"⚠️ Kung mali ang PIN o walang reply → hindi ma-a-add.")
                except discord.HTTPException:
                    pass
                return await interaction.followup.send(
                    "🔑 PIN required — i-check ang DM mo at i-reply ang `/pin <PIN>`.",
                    ephemeral=True)
            ok = await handle_whitelist_pin(guild, interaction.user, user.id, pin)
            if ok:
                return await interaction.followup.send(
                    f"✅ Added {user.mention} sa whitelist (PIN verified).",
                    ephemeral=True)
            else:
                return await interaction.followup.send(
                    "❌ Mali ang PIN.", ephemeral=True)
        cfg.whitelist.append(user.id)
        save_state(guild)
        await log_event(guild, orange_embed(
            "⚠️ WHITELIST ADDED (no PIN)",
            f"<@{user.id}> na-add sa whitelist ni {interaction.user.mention} "
            f"pero walang PIN configured!"))
        await interaction.followup.send(
            f"⚠️ Added {user.mention} sa whitelist (WALANG PIN — i-set ang `/setpin`!).",
            ephemeral=True)
    except Exception as e:
        log.exception("whitelist failed")
        await interaction.followup.send(f"❌ Error: `{e}`", ephemeral=True)

@bot.tree.command(name="whitelistlist", description="Listahan ng whitelisted users")
async def whitelistlist_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    if not cfg.whitelist:
        return await interaction.followup.send("Walang whitelisted users.")
    lines = []
    for uid in cfg.whitelist:
        m = guild.get_member(uid)
        lines.append(f"{m.mention if m else f'<@{uid}>'} — `{uid}`")
    await interaction.followup.send(
        f"**✅ Whitelisted ({len(cfg.whitelist)}):**\n" + "\n".join(lines[:30]))

@bot.tree.command(name="raid", description="Toggle raid mode")
async def raid_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.raid_mode = not cfg.raid_mode
    save_state(guild)
    await interaction.followup.send(f"🔒 Raid mode: {'ON — lockdown' if cfg.raid_mode else 'off'}.")

@bot.tree.command(name="lockdown", description="Full server lockdown")
async def lockdown_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.lockdown = not cfg.lockdown
    cfg.freeze = cfg.lockdown
    save_state(guild)
    await interaction.followup.send(
        f"🔐 Lockdown: {'ON — lahat ng channel locked' if cfg.lockdown else 'off'}.")

@bot.tree.command(name="freeze", description="Toggle freeze")
async def freeze_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.freeze = not cfg.freeze
    save_state(guild)
    await interaction.followup.send(f"❄️ Freeze: {'ON' if cfg.freeze else 'off'}.")

@bot.tree.command(name="panic", description="Panic mode — lockdown + undo")
async def panic_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    st = get_state(guild)
    cfg = st.cfg
    cfg.panic = True
    save_state(guild)
    for uid, d in list(st.suspects.items()):
        member = guild.get_member(uid)
        if member:
            await quarantine(guild, member, cfg)
            undone = await undo_attacker(guild, uid, d["since"], cfg)
            if undone:
                await log_event(guild, discord.Embed(
                    title="♻️ PANIC UNDO", color=0x2ECC71,
                    description="\n".join(f"- {u}" for u in undone[:25]),
                    timestamp=discord.utils.utcnow()))
    await interaction.followup.send("🚨 Panic done. `/panic_off` para bubuksan.")

@bot.tree.command(name="panic_off", description="Off panic mode")
async def panic_off_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.panic = False
    save_state(guild)
    await interaction.followup.send("🚨 Panic mode OFF.")

@bot.tree.command(name="emergency", description="Emergency lockdown + kick suspicious")
async def emergency_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    st = get_state(guild)
    cfg = st.cfg
    cfg.panic = True
    cfg.lockdown = True
    save_state(guild)
    kicked = 0
    for uid in list(st.suspects.keys()):
        member = guild.get_member(uid)
        if member:
            try:
                await member.kick(reason="ZESTO emergency")
                kicked += 1
            except discord.HTTPException:
                pass
    await log_event(guild, red_embed(
        "🚨 EMERGENCY", f"Emergency lockdown! {kicked} suspicious users kicked."))
    await interaction.followup.send(f"🚨 Emergency done — {kicked} suspects kicked.")

@bot.tree.command(name="autopunish", description="Toggle auto-punish")
async def autopunish_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.auto_punish = not cfg.auto_punish
    save_state(guild)
    await interaction.followup.send(f"Auto-punish: {'ON' if cfg.auto_punish else 'off'}.")

@bot.tree.command(name="autosnapshot", description="Toggle auto-snapshot")
async def autosnapshot_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.auto_snapshot = not cfg.auto_snapshot
    save_state(guild)
    await interaction.followup.send(f"Auto-snapshot: {'ON' if cfg.auto_snapshot else 'off'}.")

@bot.tree.command(name="undoall", description="Undo lahat ng suspects")
async def undoall_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    st = get_state(guild)
    cfg = st.cfg
    total = []
    for uid, d in list(st.suspects.items()):
        total += await undo_attacker(guild, uid, 0, cfg)
    await interaction.followup.send("♻️ Undoall:\n" + ("\n".join(f"- {u}" for u in total[:25]) or "wala nang mababalik.") if total else "Walang na-undo.")

@bot.tree.command(name="undo", description="Undo actions of a user")
@app_commands.describe(user="User to undo")
async def undo_cmd(interaction: discord.Interaction, user: discord.Member):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    undone = await undo_attacker(guild, user.id, 0, cfg)
    await interaction.followup.send("♻️ Undo:\n" + ("\n".join(f"- {u}" for u in undone[:25]) or "wala nang mababalik.") if undone else "Walang na-undo.")

@bot.tree.command(name="suspects", description="Listahan ng suspects")
async def suspects_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    st = get_state(interaction.guild)
    lines = [f"<@{uid}> — {d['actions']} actions" for uid, d in st.suspects.items()]
    await interaction.followup.send("Suspects:\n" + ("\n".join(lines) or "wala") if lines else "Walang suspects.")

@bot.tree.command(name="evidence", description="Show evidence")
@app_commands.describe(user="User to show evidence")
async def evidence_cmd(interaction: discord.Interaction, user: discord.Member):
    await interaction.response.defer()
    st = get_state(interaction.guild)
    ev = [e for e in st.evidence if e["actor"] == user.id]
    if not ev:
        return await interaction.followup.send(f"Walang evidence kay {user.mention}.")
    lines = [f"`{time.strftime('%H:%M:%S', time.localtime(e['t']))}` — {e['desc']}" for e in ev[-20:]]
    await interaction.followup.send(
        f"📎 Evidence kay {user.mention}:\n" + "\n".join(lines))

@bot.tree.command(name="watch", description="Watch user")
@app_commands.describe(user="User to watch")
async def watch_cmd(interaction: discord.Interaction, user: discord.Member):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    if user.id in cfg.watchlist:
        cfg.watchlist.remove(user.id)
        await interaction.followup.send(f"👁️ Removed {user.mention} sa watchlist.")
    else:
        cfg.watchlist.append(user.id)
        await interaction.followup.send(f"👁️ Added {user.mention} sa watchlist.")
    save_state(guild)

@bot.tree.command(name="quarantine", description="Quarantine a user")
@app_commands.describe(user="User to quarantine")
async def quarantine_cmd(interaction: discord.Interaction, user: discord.Member):
    await interaction.response.defer()
    cfg = get_state(interaction.guild).cfg
    ok = await quarantine(interaction.guild, user, cfg)
    await interaction.followup.send("🔒 Quarantined." if ok else "Hindi kayang tanggalin roles.")

@bot.tree.command(name="unquarantine", description="Unquarantine a user")
@app_commands.describe(user="User to unquarantine")
async def unquarantine_cmd(interaction: discord.Interaction, user: discord.Member):
    await interaction.response.defer()
    st = get_state(interaction.guild)
    st.suspects.pop(user.id, None)
    await interaction.followup.send(f"Removed {user.mention} sa suspects list.")

@bot.tree.command(name="blacklist", description="Add/remove blacklist")
@app_commands.describe(user="User to blacklist/unblacklist")
async def blacklist_cmd(interaction: discord.Interaction, user: discord.Member):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    if user.id in cfg.blacklist:
        cfg.blacklist.remove(user.id)
        await interaction.followup.send(f"Removed {user.mention} sa blacklist.")
    else:
        cfg.blacklist.append(user.id)
        await interaction.followup.send(f"Added {user.mention} sa blacklist.")
    save_state(guild)

@bot.tree.command(name="trust", description="Set trusted/admin role")
@app_commands.describe(role="Role na trusted")
async def trust_cmd(interaction: discord.Interaction, role: discord.Role):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.admin_role_id = role.id
    save_state(guild)
    await interaction.followup.send(f"Trusted role: {role.mention}.")

@bot.tree.command(name="purge", description="Purge messages ng user")
@app_commands.describe(user="User", n="Bilang ng messages")
async def purge_cmd(interaction: discord.Interaction,
                    user: discord.Member, n: Optional[int] = 50):
    await interaction.response.defer()
    channel = interaction.channel
    deleted = 0
    async for m in channel.history(limit=n or 50):
        if m.author.id == user.id:
            try:
                await m.delete()
                deleted += 1
            except discord.HTTPException:
                pass
    await interaction.followup.send(f"🧹 Tinanggal ang {deleted} messages ni {user.mention}.")

@bot.tree.command(name="clone", description="Clone a channel")
@app_commands.describe(channel="Channel to clone")
async def clone_cmd(interaction: discord.Interaction, channel: discord.TextChannel):
    await interaction.response.defer()
    await channel.clone(reason="ZESTO clone")
    await interaction.followup.send(f"📋 Ginaya ang {channel.mention}.")

@bot.tree.command(name="vault", description="Ipakita ang ZESTO VAULT")
async def vault_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    cat = await ensure_vault(interaction.guild)
    await interaction.followup.send(f"🗄️ Vault: {cat.mention if cat else 'hindi nagawa'}")

@bot.tree.command(name="vaultsetup", description="Setup vault channels")
async def vaultsetup_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    await ensure_vault(guild)
    cfg = get_state(guild).cfg
    await interaction.followup.send(
        f"🗄️ Vault setup done:\n"
        f"Logs: <#{cfg.vault_log_channel_id}>\n"
        f"Evidence: <#{cfg.vault_evidence_channel_id}>\n"
        f"Alerts: <#{cfg.vault_alerts_channel_id}>\n"
        f"Backups: <#{cfg.vault_backup_channel_id}>\n"
        f"Design: <#{cfg.vault_design_channel_id}>")

@bot.tree.command(name="guardian", description="Show guardian role")
async def guardian_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    role = await ensure_guardian(interaction.guild)
    await interaction.followup.send(
        f"🛡️ Guardian role: {role.mention if role else 'hindi nagawa'}")

@bot.tree.command(name="rejoin", description="Force bot rejoin")
async def rejoin_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    await interaction.followup.send("🔁 Rejoin check — bot ay nandito pa.")

@bot.tree.command(name="logs", description="Ipakita ang huling logs")
@app_commands.describe(ltype="Type ng logs (optional)", n="Bilang ng logs")
async def logs_cmd(interaction: discord.Interaction,
                   ltype: Optional[str] = None, n: Optional[int] = 15):
    await interaction.response.defer()
    guild = interaction.guild
    recs = LOGS.read(guild, ltype, n or 15)
    if not recs:
        return await interaction.followup.send("Walang logs.")
    lines = [f"`{time.strftime('%m-%d %H:%M:%S', time.localtime(r['t']))}` **{LOG_TYPES.get(r['type'], r['type'])}** — {r['title']}: {(r['desc'] or '')[:120]}" for r in recs[-15:]]
    await interaction.followup.send("**📜 Logs:**\n" + "\n".join(lines))

@bot.tree.command(name="nukeattempts", description="Nuke attempt logs")
async def nukeattempts_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    recs = LOGS.read(guild, "nukeattempt", 20)
    if not recs:
        return await interaction.followup.send("Walang nuke attempt logs.")
    lines = [f"`{time.strftime('%m-%d %H:%M:%S', time.localtime(r['t']))}` — {r['title']}: {(r['desc'] or '')[:120]}" for r in recs[-15:]]
    await interaction.followup.send("**💥 Nuke attempts:**\n" + "\n".join(lines))

@bot.tree.command(name="unknownlogs", description="Unknown event logs")
async def unknownlogs_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    recs = LOGS.read(guild, "unknownrole", 20)
    if not recs:
        return await interaction.followup.send("Walang unknown role logs.")
    lines = [f"`{time.strftime('%m-%d %H:%M:%S', time.localtime(r['t']))}` — {r['title']}: {(r['desc'] or '')[:120]}" for r in recs[-15:]]
    await interaction.followup.send("**❓ Unknown logs:**\n" + "\n".join(lines))

@bot.tree.command(name="roleabuse", description="Role abuse logs")
async def roleabuse_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    recs = LOGS.read(guild, "role", 20)
    if not recs:
        return await interaction.followup.send("Walang role abuse logs.")
    lines = [f"`{time.strftime('%m-%d %H:%M:%S', time.localtime(r['t']))}` — {r['title']}: {(r['desc'] or '')[:120]}" for r in recs[-15:]]
    await interaction.followup.send("**🎭 Role abuse logs:**\n" + "\n".join(lines))

@bot.tree.command(name="joinkick", description="Join/kick logs")
async def joinkick_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    recs = LOGS.read(guild, "member", 20) + LOGS.read(guild, "ban", 20)
    if not recs:
        return await interaction.followup.send("Walang join/kick logs.")
    lines = [f"`{time.strftime('%m-%d %H:%M:%S', time.localtime(r['t']))}` — {r['title']}: {(r['desc'] or '')[:120]}" for r in recs[-15:]]
    await interaction.followup.send("**👥 Join/kick logs:**\n" + "\n".join(lines))

@bot.tree.command(name="channelops", description="Channel operation logs")
async def channelops_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    recs = (LOGS.read(guild, "channelop", 20)
            + LOGS.read(guild, "unauthorizedchannel", 20)
            + LOGS.read(guild, "channelcreate", 20)
            + LOGS.read(guild, "channeldelete", 20)
            + LOGS.read(guild, "channelmodify", 20))
    if not recs:
        return await interaction.followup.send("Walang channel op logs.")
    recs = sorted(recs, key=lambda r: r.get("t", 0))[-15:]
    lines = [f"`{time.strftime('%m-%d %H:%M:%S', time.localtime(r['t']))}` — {r['title']}: {(r['desc'] or '')[:120]}" for r in recs]
    await interaction.followup.send("**🚪 Channel op logs:**\n" + "\n".join(lines))

@bot.tree.command(name="inviteguard", description="Toggle invite guard")
async def inviteguard_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.invite_guard = not cfg.invite_guard
    save_state(guild)
    await interaction.followup.send(f"✉️ Invite guard: {'ON' if cfg.invite_guard else 'off'}.")

@bot.tree.command(name="botcheck", description="Check bots in server")
async def botcheck_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    bots = [m for m in guild.members if m.bot]
    lines = [f"{m.mention} — `{m.id}` — {'ZESTO' if m.id == bot.user.id else 'other'}" for m in bots]
    await interaction.followup.send("🤖 Bots sa server:\n" + ("\n".join(lines) or "wala"))

@bot.tree.command(name="security", description="Security overview")
async def security_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    st = get_state(guild)
    cfg = st.cfg
    embed = discord.Embed(title="🛡️ Security Overview", color=0x3498DB)
    embed.add_field(name="Raid mode", value="ON" if cfg.raid_mode else "off", inline=True)
    embed.add_field(name="Freeze", value="ON" if cfg.freeze else "off", inline=True)
    embed.add_field(name="Panic", value="ON" if cfg.panic else "off", inline=True)
    embed.add_field(name="Lockdown", value="ON" if cfg.lockdown else "off", inline=True)
    embed.add_field(name="Safe mode", value="ON" if cfg.safe_mode else "off", inline=True)
    embed.add_field(name="Design lock", value="ON" if cfg.design_lock else "off", inline=True)
    embed.add_field(name="Design protection", value="ON" if cfg.design_protection else "off", inline=True)
    embed.add_field(name="PIN required", value="ON" if cfg.design_pin_required else "off", inline=True)
    embed.add_field(name="Whitelist-only channels", value="ON" if cfg.whitelist_only_channels else "off", inline=True)
    embed.add_field(name="Admin bypass channels", value="ON" if cfg.admin_bypass_channel_ops else "off", inline=True)
    embed.add_field(name="Auto-backup channel op", value="ON" if cfg.auto_backup_on_channel_op else "off", inline=True)
    embed.add_field(name="Backup to vault", value="ON" if cfg.backup_to_vault else "off", inline=True)
    embed.add_field(name="Invite guard", value="ON" if cfg.invite_guard else "off", inline=True)
    embed.add_field(name="Suspects", value=str(len(st.suspects)), inline=True)
    embed.add_field(name="Locked admins", value=str(len(cfg.locked_admins)), inline=True)
    embed.add_field(name="Designs saved", value=str(len(st.channel_designs)), inline=True)
    embed.add_field(name="Guardian", value=f"<@&{cfg.guardian_role_id}>" if cfg.guardian_role_id else "—", inline=True)
    await interaction.followup.send(embed=embed)

@bot.tree.command(name="audit", description="Show recent audit logs")
async def audit_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    lines = []
    async for e in fetch_audit(guild, time.time() - 300):
        lines.append(f"`{e.created_at.strftime('%H:%M:%S')}` **{e.action.name}** — {e.user} → {e.target}")
        if len(lines) >= 20:
            break
    await interaction.followup.send("**📋 Audit logs:**\n" + ("\n".join(lines) or "wala"))

@bot.tree.command(name="logtypes", description="Lahat ng uri ng logs")
async def logtypes_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    await interaction.followup.send("**Log types:** " + ", ".join(f"`{k}`" for k in LOG_TYPES))

@bot.tree.command(name="logchannel", description="Set log channel")
@app_commands.describe(channel="Channel")
async def logchannel_cmd(interaction: discord.Interaction, channel: discord.TextChannel):
    await interaction.response.defer()
    guild = interaction.guild
    cfg = get_state(guild).cfg
    cfg.log_channel_id = channel.id
    save_state(guild)
    await interaction.followup.send(f"📝 Log channel set: {channel.mention}.")

@bot.tree.command(name="stats", description="Bot stats")
async def stats_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    guild = interaction.guild
    st = get_state(guild)
    embed = discord.Embed(title="📊 ZESTO Stats", color=0x3498DB)
    embed.add_field(name="Guilds", value=str(len(bot.guilds)), inline=True)
    embed.add_field(name="Members", value=str(len(guild.members)), inline=True)
    embed.add_field(name="Channels", value=str(len(guild.channels)), inline=True)
    embed.add_field(name="Roles", value=str(len(guild.roles)), inline=True)
    embed.add_field(name="Suspects", value=str(len(st.suspects)), inline=True)
    embed.add_field(name="Latency", value=f"{round(bot.latency * 1000)}ms", inline=True)
    await interaction.followup.send(embed=embed)

@bot.tree.command(name="ping", description="Latency ng bot")
async def ping_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    await interaction.followup.send(f"🏓 Pong! `{round(bot.latency * 1000)}ms`")

@bot.tree.command(name="check", description="Check user info")
@app_commands.describe(user="User to check")
async def check_cmd(interaction: discord.Interaction, user: discord.Member):
    await interaction.response.defer()
    st = get_state(interaction.guild)
    cfg = st.cfg
    roles = [r.mention for r in user.roles if not r.is_default()]
    embed = discord.Embed(title=f"🔍 Check: {user}", color=0x3498DB)
    embed.add_field(name="ID", value=str(user.id), inline=True)
    embed.add_field(name="Staff?", value="Yes" if is_staff(user, cfg) else "No", inline=True)
    embed.add_field(name="Whitelisted?", value="Yes" if is_whitelisted(user, cfg) else "No", inline=True)
    embed.add_field(name="Locked admin?", value="Yes" if is_locked_admin(user, cfg) else "No", inline=True)
    embed.add_field(name="Blacklisted?", value="Yes" if user.id in cfg.blacklist else "No", inline=True)
    embed.add_field(name="Watched?", value="Yes" if user.id in cfg.watchlist else "No", inline=True)
    embed.add_field(name="Roles", value=", ".join(roles) or "wala", inline=False)
    await interaction.followup.send(embed=embed)

@bot.tree.command(name="help", description="ZESTO help")
async def help_cmd(interaction: discord.Interaction):
    await interaction.response.defer()
    await interaction.followup.send(
        "**ZESTO v12.0 Commands**\n"
        "`/setup` `/status` `/raid` `/lockdown` `/freeze` `/panic` `/panic_off` `/emergency`\n"
        "`/safemode` `/lockadmin` `/unlockadmin` `/recovery` `/recovery_off` `/rolelock`\n"
        "`/setpin` `/pin` `/designsnapshot` `/designlock` `/designdiff` `/designrestore`\n"
        "`/channelgate` `/adminbypass` `/whitelist` `/whitelistlist`\n"
        "`/autobackup` `/vaultupload` `/backup` `/restore`\n"
        "`/autopunish` `/autosnapshot` `/undoall` `/undo`\n"
        "`/suspects` `/evidence` `/watch` `/quarantine` `/unquarantine`\n"
        "`/blacklist` `/trust` `/purge` `/clone`\n"
        "`/vault` `/vaultsetup` `/guardian` `/rejoin`\n"
        "`/logs` `/nukeattempts` `/unknownlogs` `/roleabuse` `/joinkick` `/channelops`\n"
        "`/inviteguard` `/botcheck` `/security` `/audit` `/logtypes` `/logchannel`\n"
        "`/stats` `/ping` `/check` `/help`"
    )

# ------------------------------------------------------------ Render web ---

web_app = Flask(__name__)

@web_app.route("/")
def health():
    return "ZESTO v12.0 online", 200

def run_web():
    port = int(os.environ.get("PORT", 8080))
    web_app.run(host="0.0.0.0", port=port)

# ----------------------------------------------------------------- main ---

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    threading.Thread(target=run_web, daemon=True).start()
    if not TOKEN:
        log.error("DISCORD_TOKEN is not set!")
    else:
        bot.run(TOKEN)
