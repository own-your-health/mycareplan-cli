//! `mycareplan`: a patient's own records from Qure4u's MyCarePlan app, as
//! a medical practice brands it, for the household medical-records system
//! (health-records/v1).

pub mod api;
pub mod app;
pub mod auth;
pub mod cli;
pub mod fsutil;
pub mod mapping;
pub mod orgs;
pub mod password_guard;
pub mod read;
pub mod reauth;
pub mod records;
pub mod session;
pub mod time;
