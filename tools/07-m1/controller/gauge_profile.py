"""Reviewed virtual gauge functions, keyed by overlay rather than project ID."""

REVIEWED = (439, 458, 460, 465, 472, 499)


def gauge_functions(overlay):
    if type(overlay) is not str or overlay not in {f'board{i}.dtbo' for i in (3, 7, 11, 15, 19, 23)}:
        raise ValueError('unknown waffle gauge overlay')
    return (439, 458, 460) if overlay in ('board3.dtbo', 'board15.dtbo') else (439, 458, 460, 499)
