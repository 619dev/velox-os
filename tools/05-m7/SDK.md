# Velox OS 0.5 离线开发包

在新的空目录解压，进入 developer。运行 shasum -a 256 -c SHA256SUMS。先准备 Node 26.15.0、Python 3.13.13、uv 和匹配平台的 uv 缓存。包内包含 pnpm 及前端依赖缓存。Python 依赖未缓存时，离线同步会失败。

    export npm_config_offline=true
    UV_PROJECT_ENVIRONMENT="$PWD/out/03m3/venv" uv sync --project tools/03-m3 --python 3.13.13 --frozen --offline
    (cd sdk && ../out/03m0/web/node_modules/.bin/pnpm install --offline --frozen-lockfile --ignore-scripts --store-dir ../out/03m0/store)
    bash motion
    bash media
    for f in out/05m5/media/*.vapp; do tools/03-m3/vapp verify "$f" out/05m5/developer.json; done

每次运行 media 都会生成新的临时身份并覆盖本次目录下的样例。包 1 为无声明的旧版 React，包 2 为同签名升级，包 3 为独立 Vue。仅在隔离诊断环境导入对应公钥。普通系统不预信任这些身份。示例的受控请求需要实验服务和临时证书。未授权时不得调用相机或播放音频。
