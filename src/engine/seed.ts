import type { SanctionEntity } from "../types.js";

/**
 * Compact canonical public-domain fallback dataset (US OFAC SDN & UN Consolidated).
 * Enables < 50 ms cold-start readiness and deterministic offline unit testing.
 * Live background refresh merges full OFAC, UN, EU & UK government lists every 6 hours.
 */
export const SEED_ENTITIES: SanctionEntity[] = [
  {
    id: "OFAC:36052",
    list: "OFAC",
    referenceId: "36052",
    primaryName: "TORNADO CASH",
    aliases: ["Tornado.cash", "Tornado Cash Protocol"],
    entityType: "entity",
    programs: ["CYBER2"],
    remarks: "Virtual currency mixer designated under E.O. 13694.",
    wallets: [
      {
        chain: "ETH",
        address: "0x8589427373D6D84E98730D7795D8f6f8731FDA16",
        normalized: "0x8589427373d6d84e98730d7795d8f6f8731fda16",
      },
      {
        chain: "ETH",
        address: "0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b",
        normalized: "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b",
      },
      {
        chain: "ETH",
        address: "0x722122dF12D4e14e13Ac3b6895a86e84145b6967",
        normalized: "0x722122df12d4e14e13ac3b6895a86e84145b6967",
      },
      {
        chain: "ETH",
        address: "0x12D66f87A04A9E220743712cE6d9bB1B5616B8Fc",
        normalized: "0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc",
      },
      {
        chain: "ETH",
        address: "0x47CE0C6eD5B0Ce3d3A51fdb1C52DC66a7c3c2936",
        normalized: "0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936",
      },
    ],
  },
  {
    id: "OFAC:27307",
    list: "OFAC",
    referenceId: "27307",
    primaryName: "LAZARUS GROUP",
    aliases: ["APT38", "HIDDEN COBRA", "Guardians of Peace", "ZINC"],
    entityType: "entity",
    programs: ["DPRK3", "CYBER2"],
    remarks: "DPRK state-sponsored cyber group.",
    wallets: [
      {
        chain: "ETH",
        address: "0x098B716B8Aaf21512996dC57EB0615e2383E2f96",
        normalized: "0x098b716b8aaf21512996dc57eb0615e2383e2f96",
      },
      {
        chain: "ETH",
        address: "0xa0e1c89Ef1a489c9C7dE96311eD5Ce5D32c20E4B",
        normalized: "0xa0e1c89ef1a489c9c7de96311ed5ce5d32c20e4b",
      },
      {
        chain: "ETH",
        address: "0x3Cffd56B47B7b41c56258D9C7731ABaDc360E073",
        normalized: "0x3cffd56b47b7b41c56258d9c7731abadc360e073",
      },
    ],
  },
  {
    id: "OFAC:35947",
    list: "OFAC",
    referenceId: "35947",
    primaryName: "GARANTEX EUROPE OU",
    aliases: ["Garantex"],
    entityType: "entity",
    programs: ["RUSSIA-EO14024", "CYBER2"],
    remarks: "Designated virtual currency exchange.",
    wallets: [
      {
        chain: "XBT",
        address: "3E6ZCKRrsdPc35bA9re33hH3j7h46S5qW2",
        normalized: "3E6ZCKRrsdPc35bA9re33hH3j7h46S5qW2",
      },
      {
        chain: "ETH",
        address: "0x6F1cA141A28907F78Ebaa64fb83A9088b02A8352",
        normalized: "0x6f1ca141a28907f78ebaa64fb83a9088b02a8352",
      },
    ],
  },
  {
    id: "OFAC:35709",
    list: "OFAC",
    referenceId: "35709",
    primaryName: "BLENDER.IO",
    aliases: ["Blender IO", "Blenderio"],
    entityType: "entity",
    programs: ["DPRK4", "CYBER2"],
    remarks: "Designated virtual currency mixer.",
    wallets: [],
  },
  {
    id: "UN:6908474",
    list: "UN",
    referenceId: "QDe.004",
    primaryName: "AL-QAIDA",
    aliases: ["AL-QA'IDA", "AL-QAEDA", "THE BASE"],
    entityType: "entity",
    programs: ["Al-Qaida"],
    remarks: "UN Security Council Consolidated List.",
    wallets: [],
  },
  {
    id: "OFAC:173",
    list: "OFAC",
    referenceId: "173",
    primaryName: "ANGLO-CARIBBEAN CO., LTD.",
    aliases: ["AVIA IMPORT"],
    entityType: "entity",
    programs: ["CUBA"],
    wallets: [],
  },
  {
    id: "EU:1",
    list: "EU",
    referenceId: "1",
    primaryName: "SADDAM HUSSEIN AL-TIKRITI",
    aliases: ["Abu Ali"],
    entityType: "individual",
    programs: ["IRQ"],
    wallets: [],
  },
  {
    id: "UK:RUS0001",
    list: "UK",
    referenceId: "RUS0001",
    primaryName: "SAMPLE DESIGNATED HOLDING LIMITED",
    aliases: ["SDH Ltd"],
    entityType: "entity",
    programs: ["Russia"],
    wallets: [],
  },
];
