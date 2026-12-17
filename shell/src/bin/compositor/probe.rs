//! M0 only: protocol visibility probe for the trusted desktop.
use super::*;

use smithay::{
    delegate_input_method_manager, delegate_text_input_manager,
    utils::Logical,
    wayland::input_method::{InputMethodHandler, PopupSurface as ImePopup},
};

impl InputMethodHandler for State {
    fn new_popup(&mut self, _: ImePopup) {}
    fn dismiss_popup(&mut self, _: ImePopup) {}
    fn popup_repositioned(&mut self, _: ImePopup) {}
    fn parent_geometry(&self, _: &WlSurface) -> Rectangle<i32, Logical> {
        Rectangle::from_size((self.layout.width, self.layout.height).into())
    }
}
delegate_input_method_manager!(State);
delegate_text_input_manager!(State);
