import json
import sys


def main():
    data = json.load(open(sys.argv[1]))
    print(len(data))


if __name__ == '__main__':
    main()
