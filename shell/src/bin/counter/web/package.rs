//! The service has already verified and sealed this generation. Never join
//! a browser URL to a filesystem path. Resolve through the signed index.
use super::*;
use std::path::PathBuf;

pub(super) struct Package {
    root: PathBuf,
    pub(super) manifest: Value,
}
impl Package {
    pub(super) fn open(root: PathBuf) -> Result<Self> {
        let manifest: Value = serde_json::from_slice(&std::fs::read(root.join("manifest.json"))?)?;
        Ok(Self { root, manifest })
    }
    pub(super) fn origin(&self) -> String {
        format!(
            "https://{}.velox.invalid",
            self.manifest["appId"].as_str().unwrap_or_default()
        )
    }
    pub(super) fn entry(&self) -> String {
        format!(
            "{}/{}",
            self.origin(),
            self.manifest["entry"].as_str().unwrap_or_default()
        )
    }
    pub(super) fn serve(&self, p: &Value, root: &str, served: bool) -> Result<Option<Value>> {
        let Some(url) = p["request"]["url"].as_str() else {
            return Ok(None);
        };
        let origin = self.origin() + "/";
        let Some(path) = url.strip_prefix(&origin) else {
            return Ok(None);
        };
        let document = p["resourceType"] == "Document";
        if p["frameId"] != root
            || p["request"]["method"] != "GET"
            || document == served
            || document && (url != self.entry())
            || !matches!(
                p["resourceType"].as_str(),
                Some("Document" | "Stylesheet" | "Image" | "Script" | "Font" | "Fetch" | "XHR")
            )
        {
            return Ok(None);
        }
        let Some(resource) = self.manifest["resources"]
            .as_array()
            .and_then(|a| a.iter().find(|r| r["path"] == path))
        else {
            return Ok(None);
        };
        let bytes = std::fs::read(self.root.join(path))?;
        if resource["size"] != bytes.len() {
            return Err("package changed".into());
        }
        Ok(Some(
            json!({"requestId":p["requestId"],"responseCode":200,"responseHeaders":[
            {"name":"Content-Type","value":resource["mediaType"]},
            {"name":"X-Content-Type-Options","value":"nosniff"},
            {"name":"Cache-Control","value":"no-store"},
            {"name":"Content-Security-Policy","value":"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox allow-scripts allow-same-origin"}
        ],"body":STANDARD.encode(bytes)}),
        ))
    }
}
pub(crate) fn trial(dir: PathBuf) -> Result<()> {
    let (mut child, mut pipe) = browser(ORIGIN, Some(Package::open(dir)?))?;
    pipe.trial = true;
    let mut s = Scene::new(&Counter::default());
    s.w = 720;
    s.h = 1038;
    pipe.pump(&s)?;
    if pipe.eval("window===top && document.readyState==='complete' && JSON.parse(window.veloxPort.hello('1.0')).capabilities.api===1 && document.body.childElementCount>0 && (!document.querySelector('#app')||document.querySelector('#app').childElementCount>0)")?!=true||pipe.broken{return Err("trial handshake".into())}
    pipe.render(&s)?;
    close_browser(&mut child, &mut pipe)?;
    eprintln!("V4 trial verified document bridge frame");
    Ok(())
}
