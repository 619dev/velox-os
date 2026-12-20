// Independent model of a single connection, with a monotonic test clock in ms.
function run(i: number, fmt: number, max: number): string {
    const request = {
        version: i < 4 ? i + 2 : 1,
        epoch: i >= 4 && i < 8 ? i + 10 : 7,
        generation: i >= 8 && i < 12 ? i : 2,
        id: i === 12 ? 0 : 1,
        format: i >= 13 && i < 17 ? i : fmt,
        size: i === 17 ? 0 : i >= 18 && i < 22 ? max + i : max,
        ttl: i === 22 ? 0 : i >= 23 && i < 27 ? 10000 + i : 1000,
    };
    let generation = 2, last = 0, clock = 0;
    let active = false;
    function begin() {
        const {version, epoch, id, format, size, ttl} = request;
        if (version !== 1 || format !== fmt) return 'Unsupported';
        if (epoch !== 7 || request.generation !== generation) return 'Stale';
        if (!id || !size || size > max || !ttl || ttl > 10000 ||
            (fmt === 1 && size % 4) || (fmt === 3 && size !== max)) return 'Invalid';
        if (id <= last) return 'Duplicate';
        last = id;
        active = true;
        return 'OK';
    }
    function finish(owner = 'a') {
        if (!active || owner !== 'a' || generation !== request.generation) return 'Stale';
        active = false;
        return clock >= request.ttl ? 'Expired' : 'OK';
    }
    const result = begin();
    if (result !== 'OK') return result;
    switch (i) {
        case 27: return begin();
        case 28: return finish('b');
        case 29: clock = 1000; break;
        case 30: active = false; break;
        case 31: generation++; active = false; break;
        case 32: if (finish() !== 'OK') throw Error('cancel'); break;
        case 33:
            clock = 2000;
            if (clock >= request.ttl) active = false;
            return active ? 'Leak' : 'OK';
        case 34:
            if (finish() !== 'OK') throw Error('take');
            generation++;
            return request.generation === generation ? 'Late' : 'OK';
    }
    return finish();
}
for (const [domain, format, max] of [
    ['audio', 1, 192000], ['network', 2, 1048576], ['camera', 3, 614400],
] as const) {
    for (let i = 0; i < 36; i++) console.log('VECTOR', domain, i, run(i, format, max));
}
