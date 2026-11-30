"use client";
import { memo } from "react";
import { createPortal } from "react-dom";
import { cn } from "@/lib/utils";
import { useChartPortalContainer, useChartStable, useYScale } from "./chart-context";
import { resolveYAxisTickCount } from "./y-axis-ticks";

export function YAxis(props) {
  const { containerRef } = useChartStable();
  const container = useChartPortalContainer(containerRef);
  if (!container) return null;

  return <YAxisInner {...props} container={container} />;
}

const YAxisInner = memo(function YAxisInner({
  yAxisId,
  numTicks = 5,
  className = "",
  tickFormatter = (val) => Number(val).toLocaleString(),
  container,
}) {
  const { margin } = useChartStable();
  const yScale = useYScale(yAxisId);

  if (!yScale || typeof yScale.ticks !== "function") return null;

  const count = resolveYAxisTickCount(numTicks);
  const ticks = yScale.ticks(count);

  return createPortal(
    <div className="pointer-events-none absolute inset-0">
      {ticks.map((tickVal) => {
        const yPos = (yScale(tickVal) ?? 0) + margin.top;
        return (
          <div
            key={tickVal}
            className="absolute flex items-center justify-end"
            style={{
              top: yPos,
              left: 4,
              width: Math.max(0, margin.left - 10),
              transform: "translateY(-50%)",
            }}
          >
            <span
              className={cn(
                "whitespace-nowrap text-[11px] font-mono tabular-nums text-slate-300",
                className
              )}
            >
              {tickFormatter(tickVal)}
            </span>
          </div>
        );
      })}
    </div>,
    container
  );
});

YAxis.displayName = "YAxis";
export default YAxis;
