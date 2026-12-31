//! One line of a plan.

pub struct Item {
    pub name: String,
    pub about: &'static str,
    pub rule: &'static str,
    pub state: State,
}

pub enum State {
    /// Not in this server, so there is nothing to set.
    Missing(&'static str),
    Unreadable(String),
    Keep(String),
    Change {
        from: String,
        to: String,
    },
}
