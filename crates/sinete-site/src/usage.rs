//! Administrative rules for A1 portal access and their approval queue.

mod application;
mod change;
mod confirmation;
mod native;
mod routes;
mod scope;
mod store;
mod view;

use self::application::ReleaseStatus;
pub(crate) use self::application::{Application, application_name, applications};
use self::confirmation::Confirmation;
pub(crate) use self::routes::{CERTIFICATE_PATH, USER_PATH, routes};
use self::scope::Scope;
