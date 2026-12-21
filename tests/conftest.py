import sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]),str(Path(__file__).resolve().parents[1]/'vendor')]
import pytest

@pytest.fixture
def repository(tmp_path):
    root=tmp_path/'repository';root.mkdir()
    (root/'main.py').write_text("from pathlib import Path\nprint(sum([2, 3, 5]))\n",encoding='utf-8')
    (root/'README.md').write_text('# Arithmetic utility\nPrints the sum of three integers.\n',encoding='utf-8')
    return root
