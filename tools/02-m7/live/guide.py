import re
from audit import document
def status(s):
    done=0
    for p in s.split("M6 shield requested"):
        hits=[int(n) for n in re.findall(r'Draft saved=true rev=(\d+)',p)]
        matches=[n for n in hits if document(n) in p]
        recent=p.rsplit("M2 action=Recent",1)[-1]
        complete=(len(matches)>=2 and "M2 action=Recent" in p and
                  "M6 foreground slot=0" in recent and "Draft saved=true" in recent
                  and "M4 count=3 pid=" in p and "turn=0" in p and p.count("M1 rotate")>=4
                  and "phase=Thawing" in p and p.count("Draft batch active=false field=0")>=4)
        if complete: done+=1
    title=f'02-A · 已完成 {done}/10'
    def msg(x,allow=False): return [title,x,allow]
    if complete:
        return msg('本轮通过！点下方锁屏。'+('请暂停并通知我。' if done>=10 else '再解锁，开始下一轮。'),True)
    if done>=10 or "M6 stalled" in p:
        return msg('按聊天中的故障测试指引操作。',True)
    if "Shell frame Velox" not in p: return msg('点蓝色按钮解锁 → Draft')
    if "M6 foreground slot=0" not in p: return msg('点紫色 Draft')
    if "M4 count=3 pid=" in p:
        if "M2 action=Recent" not in p:
            return msg('从青色线内向上滑到画面中间，按住不动 1 秒，看到任务卡再松手。勿锁屏。')
        if "M6 foreground slot=0" not in recent: return msg('点 Draft 卡片中间，勿点 ×')
        if 'Draft saved=true' not in recent: return msg('确认选中公园，点上方 Save，再等校验')
        return msg('正在校验，如未通过请暂停并告诉我。')
    if "M6 foreground slot=1" in p: return msg('点 + 加到 3，等 5 秒，勿锁屏')
    if "M2 action=Home" in p: return msg('打开 Counter → 加到 3')
    if matches:
        n=p.count('M1 rotate')
        if n%4 or n==0: return msg(f'选区正确。点下方旋转，每次等画面稳定，还需 {4-n%4} 次')
        return msg('从青色线向上快速划过约四分之一屏，马上松手回桌面')
    n=p.count('Draft batch active=false field=0')
    if n<3: return msg(['点 All，拼 jintian 选今天','拼 qu，点首选去','拼 beijing，点首选北京'][n])
    if n==3: return msg('下方 Shift → 键盘 ← 两次，选中北京。拼 gongyuan 点首选公园')
    return msg('下方 Shift → 键盘 ← 两次，选中公园 → Save，等校验')
