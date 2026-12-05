pub struct PolicyVersion(pub u64);

pub struct ModelId(pub String);

pub enum AgentRole {
    Planner,
    Worker,
    Auditor,
}

pub enum FsAccessMode {
    ReadOnly,
    ReadWrite,
}

pub enum PolicyValue<T>
where
    T: Ord,
{
    Locked {
        value: T,
    },
    Bounded {
        default: T,
        min: Option<T>,
        max: Option<T>,
    },
    Default {
        value: T,
    },
}

pub struct UlimitSpec {

}
