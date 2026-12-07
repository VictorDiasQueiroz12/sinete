use uuid::Uuid;

#[derive(Clone, Copy)]
pub(super) enum Scope {
    Certificate(Uuid),
    User(Uuid),
}
