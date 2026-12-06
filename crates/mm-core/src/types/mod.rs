//! Typed protocol objects, each with its exact CBOR form.
//!
//! Admission and mesh-trust objects (Charter, NodeCert, Endorsement,
//! Revocation, suspension, PeerRecord, OperatorCert and the rest) belong to
//! the admission task: their type codes and header rules are already in
//! [`crate::object::ObjectType`], so adding a body here is all they need.

pub mod evidence;
pub mod identity;
pub mod mail;
pub mod receipts;

pub use evidence::{CommittedWraps, DisclosedCapsule, DisclosedWrap, EvidenceBundle};
pub use identity::{
    DeviceCert, KeyBundle, KeyShare, Moved, NodeKeys, UserCert, UserCertKind, UserRef,
    is_valid_local, is_valid_node_name, parse_address,
};
pub use mail::{
    AttachmentInfo, AttachmentRef, BlobRef, Envelope, IncomingMail, Message, Part, ReceiptRequest,
    RecipientEntry, Sealed, SelfCopy, SentCopy, Submission, SubmissionDest, SubmissionDests,
    Submit,
};
pub use receipts::{
    AcceptReceipt, Bounce, CustodyReceipt, DeliveryReceipt, Grant, ReadReceipt, ReadStatus,
    ReceiptEnvelope, ReceiptItem, ReceiptItemKind, RejectCode, ReleaseReceipt, Stamp, StampKind,
    SubmissionReceipt, Which,
};
