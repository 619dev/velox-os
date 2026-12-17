//! Original, offline demonstration vocabulary v1. No user history.
pub fn words(code: &str) -> &'static [&'static str] {
    match code {
        "gongyuan" => &["公园", "公元", "工院"],
        "gong" => &["公", "工", "功"],
        "yuan" => &["园", "元", "院"],
        "ni" => &["你", "呢", "泥"],
        "hao" => &["好", "号", "浩"],
        "nihao" => &["你好", "拟好"],
        "shi" => &["是", "时", "事"],
        "jie" => &["界", "接", "街"],
        "shijie" => &["世界", "时节"],
        "wo" => &["我", "握"],
        "ai" => &["爱", "哎"],
        "zhong" => &["中", "种"],
        "guo" => &["国", "过"],
        "zhongguo" => &["中国"],
        "beijing" => &["北京", "背景"],
        "shanghai" => &["上海"],
        "jin" => &["今", "进"],
        "tian" => &["天", "田"],
        "jintian" => &["今天"],
        "tianqi" => &["天气"],
        "women" => &["我们"],
        "qu" => &["去", "区"],
        "chi" => &["吃", "迟"],
        "fan" => &["饭", "反"],
        "zaijian" => &["再见"],
        "xiexie" => &["谢谢"],
        "shouji" => &["手机"],
        "shuru" => &["输入"],
        "pinyin" => &["拼音"],
        "zhongwen" => &["中文"],
        "ceshi" => &["测试"],
        "caogao" => &["草稿"],
        "baocun" => &["保存"],
        "wenben" => &["文本"],
        "bianji" => &["编辑"],
        "xitong" => &["系统"],
        "yidong" => &["移动"],
        "jianpan" => &["键盘"],
        "kuaile" => &["快乐"],
        "chun" => &["春"],
        "mingtian" => &["明天"],
        "zao" => &["早"],
        "wan" => &["晚"],
        "an" => &["安"],
        "de" => &["的", "得"],
        "le" => &["了", "乐"],
        "ma" => &["吗", "马"],
        "hen" => &["很"],
        "zai" => &["在", "再"],
        _ => &[],
    }
}
pub const CANCEL: u32 = 256;
pub const EMOJI: u32 = 257;
pub const BACK: u32 = 8;
pub const ENTER: u32 = 13;
pub const MODE: u32 = 258;
pub const FIRST: u32 = 259;
#[derive(Default)]
pub struct Engine {
    pub pre: String,
    pub english: bool,
}
impl Engine {
    pub fn key(&mut self, k: u32) -> Option<String> {
        let c = char::from_u32(k)?;
        let mut out = None;
        match k {
            CANCEL => self.pre.clear(),
            MODE => {
                self.pre.clear();
                self.english = !self.english;
            }
            BACK => {
                self.pre.pop();
            }
            EMOJI => {
                self.pre.clear();
                out = Some("🙂".into());
            }
            ENTER if self.pre.is_empty() => out = Some("\n".into()),
            ENTER => out = Some(std::mem::take(&mut self.pre)),
            32 if self.pre.is_empty() => out = Some(" ".into()),
            32 | FIRST..=261 if !self.pre.is_empty() => {
                let i = k.saturating_sub(FIRST) as usize;
                if let Some(w) = words(&self.pre).get(i) {
                    out = Some((*w).into());
                    self.pre.clear();
                }
            }
            97..=122 if !self.english => {
                if self.pre.len() < 24 {
                    self.pre.push(c);
                }
            }
            33..=126 if self.pre.is_empty() => out = Some(c.to_string()),
            _ => {}
        }
        out
    }
}
#[test]
fn alternatives() {
    let mut e = Engine::default();
    for b in b"gongyuan" {
        assert_eq!(e.key((*b).into()), None);
    }
    assert_eq!(e.key(FIRST + 1).as_deref(), Some("公元"));
    assert_eq!(e.key(FIRST), None);
}
