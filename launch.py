from pathlib import Path
import sys
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parent / 'vendor')]
from sandbox_app.__main__ import main
if __name__ == '__main__':
    main()
