use serde::{Deserialize, Serialize};

pub type UserId = u64;
pub type GuildId = u64;
pub type ChannelId = u64;
pub type MessageId = u64;
pub type EpochId = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    KetuaTongkrongan,
    Hansip,
    Warga,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::KetuaTongkrongan => "Owner",
            Self::Hansip => "Moderator",
            Self::Warga => "Member",
        }
    }

    pub fn can_manage_channels(self) -> bool {
        matches!(self, Self::KetuaTongkrongan | Self::Hansip)
    }

    pub fn can_moderate_messages(self) -> bool {
        matches!(self, Self::KetuaTongkrongan | Self::Hansip)
    }

    pub fn can_moderate_target(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::KetuaTongkrongan, Self::Hansip | Self::Warga) | (Self::Hansip, Self::Warga)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresenceStatus {
    Online,
    Idle,
    DoNotDisturb,
    Invisible,
}

impl PresenceStatus {
    pub const ALL: [PresenceStatus; 4] = [
        Self::Online,
        Self::Idle,
        Self::DoNotDisturb,
        Self::Invisible,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Online => "Online",
            Self::Idle => "Idle",
            Self::DoNotDisturb => "Do Not Disturb",
            Self::Invisible => "Invisible",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelKind {
    WarungTeks,
    WarungSuara,
    DirectMessage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReactionKind {
    Kwek,
    Ngakak,
    Turu,
    Api,
}

impl ReactionKind {
    pub const ALL: [ReactionKind; 4] = [Self::Kwek, Self::Ngakak, Self::Turu, Self::Api];

    pub fn badge(self) -> &'static str {
        match self {
            Self::Kwek => "Quack",
            Self::Ngakak => "Haha",
            Self::Turu => "Sleep",
            Self::Api => "Fire",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SoundEffect {
    Kwek,
    TerompetGagal,
    Boing,
    LaserKuantum,
}

impl SoundEffect {
    pub const ALL: [SoundEffect; 4] = [
        Self::Kwek,
        Self::TerompetGagal,
        Self::Boing,
        Self::LaserKuantum,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Kwek => "Quack!",
            Self::TerompetGagal => "Sad Horn",
            Self::Boing => "Boing!",
            Self::LaserKuantum => "Quantum Zap",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    pub id: UserId,
    pub username: String,
    pub display_name: String,
    pub role: Role,
    pub duck_color: [u8; 3],
    pub status_line: String,
    pub presence: PresenceStatus,
    pub online: bool,
    pub voice_channel: Option<ChannelId>,
    pub muted: bool,
    pub deafened: bool,
}

impl UserProfile {
    pub fn visible_presence(&self) -> PresenceStatus {
        if !self.online {
            PresenceStatus::Invisible
        } else {
            self.presence
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuildInfo {
    pub id: GuildId,
    pub name: String,
    pub motto: String,
    pub badge_text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub id: ChannelId,
    pub guild_id: GuildId,
    pub category: String,
    pub name: String,
    pub kind: ChannelKind,
    pub topic: String,
    pub dm_participants: Option<(UserId, UserId)>,
}

impl ChannelInfo {
    pub fn allows_user(&self, user_id: UserId) -> bool {
        match self.dm_participants {
            Some((a, b)) => a == user_id || b == user_id,
            None => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub hash: [u8; 32],
    pub filename: String,
    pub mime: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionCount {
    pub kind: ReactionKind,
    pub users: Vec<UserId>,
}
