//! The notification on macOS: `NSUserNotificationCenter`. Apple has deprecated it for `UNUserNotificationCenter`, which
//! refuses programs without an Apple signature; PartnerIT's builds have none.

#![allow(deprecated)]

use super::{decide::Note, Desktop, Report, Signal};
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{define_class, msg_send, AllocAnyThread, DefinedClass};
use objc2_foundation::{NSBundle, NSString, NSUserNotification, NSUserNotificationCenter, NSUserNotificationCenterDelegate};

define_class!(
    // SAFETY: NSObject has no subclassing requirements, and the class does not implement Drop.
    #[unsafe(super(NSObject))]
    #[name = "PartnerITNotificationDelegate"]
    #[ivars = Report]
    struct Delegate;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Delegate {}

    // SAFETY: the method has the signature the protocol gives.
    unsafe impl NSUserNotificationCenterDelegate for Delegate {
        #[unsafe(method(userNotificationCenter:didActivateNotification:))]
        fn activated(&self, _center: &NSUserNotificationCenter, _notification: &NSUserNotification) {
            (self.ivars())(Signal::Clicked { token: None });
        }
    }
);

impl Delegate {
    fn new(report: Report) -> Retained<Delegate> {
        let this = Delegate::alloc().set_ivars(report);
        // SAFETY: the signature of NSObject's init.
        unsafe { msg_send![super(this), init] }
    }
}

pub struct MacOs {
    /// The centre does not keep its delegate.
    delegate: Retained<Delegate>,
    shown: Option<Retained<NSUserNotification>>,
}

impl MacOs {
    pub fn new(report: Report) -> MacOs {
        MacOs { delegate: Delegate::new(report), shown: None }
    }
}

impl Desktop for MacOs {
    fn show(&mut self, note: &Note) -> Result<(), String> {
        // Outside an application bundle (a development build) there is no centre.
        if NSBundle::mainBundle().bundleIdentifier().is_none() {
            return Err("the program is not in an application bundle".into());
        }
        self.withdraw();
        let center = NSUserNotificationCenter::defaultUserNotificationCenter();
        // SAFETY: the delegate lives as long as this value, which lives as long as the process.
        unsafe { center.setDelegate(Some(ProtocolObject::from_ref(&*self.delegate))) };
        let n = NSUserNotification::new();
        n.setTitle(Some(&NSString::from_str(&note.title)));
        n.setInformativeText(Some(&NSString::from_str(&note.body)));
        n.setHasActionButton(false);
        center.deliverNotification(&n);
        self.shown = Some(n);
        Ok(())
    }

    fn withdraw(&mut self) {
        if let Some(n) = self.shown.take() {
            NSUserNotificationCenter::defaultUserNotificationCenter().removeDeliveredNotification(&n);
        }
    }
}
