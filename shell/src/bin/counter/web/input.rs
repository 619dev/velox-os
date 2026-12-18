//! Editing state crosses the process boundary as UTF-16 offsets. Only editable
//! plain text controls participate; a page cannot request system-level actions.
use super::*;
use unicode_segmentation::UnicodeSegmentation;

fn boundary(text: &str, units: u64) -> usize {
    let mut offset = 0;
    for (byte, group) in text.grapheme_indices(true) {
        offset += group.encode_utf16().count() as u64;
        if offset > units {
            return byte;
        }
    }
    text.len()
}
impl Pipe {
    pub(super) fn import_field(&mut self) -> Result<()> {
        self.editing = false;
        let v=self.eval(r#"(()=>{const e=document.activeElement;
        if(!(e instanceof HTMLTextAreaElement || (e instanceof HTMLInputElement && ['text','search'].includes(e.type)))||e.readOnly||e.disabled)return null;
        return [e.value,e.selectionStart,e.selectionEnd]})()"#)?;
        if let (Some(text), Some(a), Some(b)) = (v[0].as_str(), v[1].as_u64(), v[2].as_u64()) {
            if text.len() <= 32768 {
                self.field = Some(draft::Field {
                    body: text.into(),
                    anchor: boundary(text, a),
                    cursor: boundary(text, b),
                });
                self.editing = true;
            }
        }
        Ok(())
    }
    pub(super) fn write_field(&mut self, s: &Scene) -> Result<()> {
        if !self.editing {
            return Ok(());
        }
        if !s.shown || !s.focused {
            self.eval(
                r#"(()=>{const e=document.activeElement;
              if(e?.dataset.veloxPreedit){
                delete e.dataset.veloxPreedit;
                e.dispatchEvent(new CompositionEvent('compositionend',{bubbles:true,data:''}));
              }
              return true})()"#,
            )?;
            return Ok(());
        }
        let data = json!([s.body, s.start, s.end, s.pre]);
        self.eval(&format!(r#"(()=>{{
        const e=document.activeElement;
        if(!(e instanceof HTMLTextAreaElement || (e instanceof HTMLInputElement && ['text','search'].includes(e.type))))return false;
        const [text,start,end,pre]={data};
        const prev=e.dataset.veloxPreedit||'';
        if(prev!==pre){{
          e.dataset.veloxPreedit=pre;
          if(!prev)e.dispatchEvent(new CompositionEvent('compositionstart',{{bubbles:true}}));
          e.dispatchEvent(new CompositionEvent(pre?'compositionupdate':'compositionend',{{data:pre,bubbles:true}}));
        }}
        if(e.value!==text){{
          const setter=Object.getOwnPropertyDescriptor(e instanceof HTMLTextAreaElement?HTMLTextAreaElement.prototype:HTMLInputElement.prototype,'value').set;
          setter.call(e,text);
          e.setSelectionRange(start,end);
          e.dispatchEvent(new InputEvent('input',{{bubbles:true,inputType:'insertText'}}));
        }}else if(e.selectionStart!==start||e.selectionEnd!==end){{
          e.setSelectionRange(start,end);
          e.dispatchEvent(new Event('select',{{bubbles:true}}));
        }}
        return true}})()"#))?;
        Ok(())
    }
}
#[test]
fn selection_units() {
    assert_eq!(boundary("你🙂a", 2), 3);
    assert_eq!(boundary("你🙂a", 3), 7);
    assert_eq!(boundary("e\u{301}a", 1), 0);
}
