use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Deserialize, Serialize)]
pub struct LoginParams {
    pub username: String,
    pub password: String
}

#[derive(Debug, Deserialize, Eq, Serialize, PartialEq)]
pub struct LoginResponse {
    pub access: String,
    pub refresh: String
}

#[derive(Debug, Deserialize, Eq, Serialize, PartialEq)]
pub struct RefreshResponse {
    pub token: String
}

#[derive(Debug, Deserialize)]
pub struct SsoLoginParams {
    pub returnto: Url
}

#[derive(Debug, Deserialize)]
pub struct SsoLoginResponseParams {
    pub sso: String,
    pub sig: String,
    pub returnto: Url
}

#[derive(Debug, Deserialize)]
pub struct SsoLogoutResponseParams {
    pub returnto: Url
}

// TODO: add default for limit
#[derive(Debug, Deserialize)]
pub struct UserSearchParams {
    pub term: String,
    pub limit: u32
}
