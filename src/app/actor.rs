thread_local! {
    pub(super) static ACTOR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    pub(super) static ACTOR_ADMIN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn actor() -> String {
    let a = ACTOR.with(|a| a.borrow().clone());
    if a.is_empty() { "the gateway".into() } else { a }
}

pub fn actor_raw() -> (String, bool) {
    (ACTOR.with(|a| a.borrow().clone()), ACTOR_ADMIN.with(|a| a.get()))
}

pub fn set_actor(name: &str, admin: bool) {
    ACTOR.with(|a| *a.borrow_mut() = name.to_string());
    ACTOR_ADMIN.with(|a| a.set(admin));
}
