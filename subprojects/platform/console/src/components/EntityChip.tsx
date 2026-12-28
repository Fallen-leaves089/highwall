interface EntityChipProps {
  entityId: string;
  onSelect: (entityId: string) => void;
  testId?: string;
}

/**
 * A clickable entity identifier.
 *
 * The hunt results, the hunt drawer and the case timeline all open the same
 * entity drawer, so the chip is one component instead of three copies of the
 * same button.
 */
export function EntityChip({ entityId, onSelect, testId }: EntityChipProps) {
  return (
    <button
      type="button"
      className="chip-button"
      onClick={() => onSelect(entityId)}
      data-testid={testId}
    >
      {entityId}
    </button>
  );
}
