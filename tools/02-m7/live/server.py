import time,runpy
from pathlib import Path
from display import command,key
while not Path('/live/bridge.py').exists():
    time.sleep(.5)
runpy.run_path('/live/bridge.py')
