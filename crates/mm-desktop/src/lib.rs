//! The native Mesh Mail desktop app (Windows, macOS, Linux), built with iced
//! on top of `mm-client`. Placeholder skeleton: one window that shows the
//! local mailbox and can queue a test message offline.

use iced::widget::{button, column, text};
use iced::{Element, Task};
use mm_client::Client;
use mm_core::{Address, Envelope, MessageId};

/// The window title.
pub const TITLE: &str = "Mesh Mail";

/// App state.
#[derive(Debug)]
pub struct App {
    client: Client,
    next_seq: u64,
    status: String,
}

/// Things the user can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    QueueTestMessage,
}

impl App {
    pub fn new() -> (Self, Task<Message>) {
        (Self::with_address(demo_address()), Task::none())
    }

    pub fn with_address(address: Address) -> Self {
        Self {
            client: Client::new(address),
            next_seq: 0,
            status: "Offline: messages wait in the outbox.".to_owned(),
        }
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::QueueTestMessage => {
                self.next_seq += 1;
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&self.next_seq.to_le_bytes());
                let envelope = Envelope {
                    id: MessageId(id),
                    from: self.client.address().clone(),
                    to: vec![self.client.address().clone()],
                    created_at_ms: 0,
                    body: Vec::new(),
                };
                self.status = match self.client.queue_outgoing(envelope) {
                    Ok(true) => "Queued a test message.".to_owned(),
                    Ok(false) => "That message is already in the outbox.".to_owned(),
                    Err(err) => format!("Could not queue: {err}"),
                };
            }
        }
        Task::none()
    }

    pub fn view(&self) -> Element<'_, Message> {
        column![
            text(TITLE).size(32),
            text(format!("Signed in as {}", self.client.address())),
            text(format!(
                "Inbox: {}   Outbox: {}",
                self.client.inbox_len(),
                self.client.outbox_len()
            )),
            text(&self.status),
            button("Queue test message").on_press(Message::QueueTestMessage),
        ]
        .spacing(12)
        .padding(24)
        .into()
    }

    pub fn outbox_len(&self) -> usize {
        self.client.outbox_len()
    }
}

fn demo_address() -> Address {
    Address::parse("me@local").expect("static address is valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queueing_fills_the_outbox() {
        let mut app = App::with_address(demo_address());
        assert_eq!(app.outbox_len(), 0);
        let _ = app.update(Message::QueueTestMessage);
        let _ = app.update(Message::QueueTestMessage);
        assert_eq!(app.outbox_len(), 2);
        assert_eq!(app.status, "Queued a test message.");
        let _ = app.view();
    }

    #[test]
    fn ids_stay_unique_past_256_messages() {
        let mut app = App::with_address(demo_address());
        for _ in 0..300 {
            let _ = app.update(Message::QueueTestMessage);
        }
        assert_eq!(app.outbox_len(), 300);
    }
}
