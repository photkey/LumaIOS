use std::fmt;

use moq_net::transport::{CloseKind, Error as TransportError};

#[derive(Debug, Clone)]
pub struct IrohTransportError {
    pub message: String,
    pub close_kind: CloseKind,
    pub session_error: Option<(u32, String)>,
    pub stream_error: Option<u32>,
}

impl IrohTransportError {
    pub fn transport(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            close_kind: CloseKind::Transport,
            session_error: None,
            stream_error: None,
        }
    }

    pub fn from_connection_error(err: &iroh::endpoint::ConnectionError) -> Self {
        use iroh::endpoint::ConnectionError;
        match err {
            ConnectionError::LocallyClosed => Self {
                message: err.to_string(),
                close_kind: CloseKind::Closed,
                session_error: None,
                stream_error: None,
            },
            ConnectionError::TimedOut => Self {
                message: err.to_string(),
                close_kind: CloseKind::IdleTimeout,
                session_error: None,
                stream_error: None,
            },
            ConnectionError::ApplicationClosed(app) => {
                let code = app.error_code.into_inner() as u32;
                let reason = String::from_utf8_lossy(&app.reason).into_owned();
                Self {
                    message: err.to_string(),
                    close_kind: CloseKind::Transport,
                    session_error: Some((code, reason)),
                    stream_error: None,
                }
            }
            _ => Self {
                message: err.to_string(),
                close_kind: CloseKind::Transport,
                session_error: None,
                stream_error: None,
            },
        }
    }

    pub fn from_write_error(err: &iroh::endpoint::WriteError) -> Self {
        use iroh::endpoint::WriteError;
        match err {
            WriteError::Stopped(code) => Self {
                message: err.to_string(),
                close_kind: CloseKind::Transport,
                session_error: None,
                stream_error: Some(code.into_inner() as u32),
            },
            WriteError::ConnectionLost(conn_err) => Self::from_connection_error(conn_err),
            _ => Self::transport(err.to_string()),
        }
    }

    pub fn from_read_error(err: &iroh::endpoint::ReadError) -> Self {
        use iroh::endpoint::ReadError;
        match err {
            ReadError::Reset(code) => Self {
                message: err.to_string(),
                close_kind: CloseKind::Transport,
                session_error: None,
                stream_error: Some(code.into_inner() as u32),
            },
            ReadError::ConnectionLost(conn_err) => Self::from_connection_error(conn_err),
            _ => Self::transport(err.to_string()),
        }
    }

    pub fn from_stopped_error(err: &iroh::endpoint::StoppedError) -> Self {
        use iroh::endpoint::StoppedError;
        match err {
            StoppedError::ConnectionLost(conn_err) => Self::from_connection_error(conn_err),
            StoppedError::ZeroRttRejected => Self::transport("0-RTT rejected"),
        }
    }

    pub fn from_send_datagram_error(err: &iroh::endpoint::SendDatagramError) -> Self {
        use iroh::endpoint::SendDatagramError;
        match err {
            SendDatagramError::ConnectionLost(conn_err) => Self::from_connection_error(conn_err),
            _ => Self::transport(err.to_string()),
        }
    }
}

impl fmt::Display for IrohTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for IrohTransportError {}

impl TransportError for IrohTransportError {
    fn close_kind(&self) -> CloseKind {
        self.close_kind
    }

    fn session_error(&self) -> Option<(u32, String)> {
        self.session_error.clone()
    }

    fn stream_error(&self) -> Option<u32> {
        self.stream_error
    }
}
