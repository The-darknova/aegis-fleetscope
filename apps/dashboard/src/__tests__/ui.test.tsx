import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

describe("UI primitives", () => {
  it("renders accessible Button and Badge primitives", () => {
    render(
      <div>
        <Button>Trigger Scan</Button>
        <Badge variant="success">Online</Badge>
      </div>,
    );

    expect(
      screen.getByRole("button", { name: "Trigger Scan" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Online")).toBeInTheDocument();
  });
});
