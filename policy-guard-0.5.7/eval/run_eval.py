"""评估 CLI：python eval/run_eval.py（在项目根目录执行）"""

import json
import sys
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.evaluator import run_evaluation  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="固化样本性能指标评估")
    parser.add_argument("--output", type=Path, help="将完整 JSON 结果保存到文件")
    args = parser.parse_args()
    result = run_evaluation()
    generation = result["generation"]
    checks = result["checks"]
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print()
    print(
        f"[指标1] 策略类型覆盖: {result['strategy_type_coverage']} 类 目标 >= 7"
    )
    print(
        f"[指标2] 策略自动生成率: {result['generation_rate'] * 100:.1f}% "
        f"({generation['success']}/{generation['total']}) 目标 >= 90%"
    )
    print(
        f"[指标3] 校验准确率: {result['check_accuracy'] * 100:.1f}% "
        f"({checks['correct']}/{checks['total']}) 目标 >= 90%"
    )
    if (generation["distinct_strategy_types"] < 7 or result["generation_rate"] < 0.9
            or result["check_accuracy"] < 0.9):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
